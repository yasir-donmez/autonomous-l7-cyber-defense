import os
import re
import ipaddress
import logging
import time
import httpx
from typing import List, Dict, Any

from agents.config import (
    BLOCKLIST_FILE_PATH,
    RATELIMIT_FILE_PATH,
    NGINX_CONTAINER_NAME,
    SERVICE_HEALTH_TARGETS,
    DEFAULT_QUARANTINE_TTL,
    ALLOWLIST,
)
from agents.models import ActionProposal
from agents.state import system_state
from agents.security import check_allowlist

logger = logging.getLogger("executor")

try:
    import docker
    docker_client = docker.from_env()
except Exception:
    docker_client = None


class Executor:
    """
    Siber Savunma Uygulayıcısı ve Eylem İcra Motoru (Executor):
      - block_at_gateway: Nginx blocklist.conf üzerinden IP engelleme.
      - rate_limit: Nginx ratelimit.conf üzerinden hız sınırlama.
      - isolate: Docker ağı izolasyonu + gateway çevre engeli.
      - restart_service: Arızalı mikroservisi yeniden başlatma.
      - release: TTL süresi dolan engelleri kaldırma.
    """

    def __init__(
        self,
        blocklist_path: str = BLOCKLIST_FILE_PATH,
        ratelimit_path: str = RATELIMIT_FILE_PATH,
    ):
        self.blocklist_path = blocklist_path
        self.ratelimit_path = ratelimit_path
        self.last_isolation: Dict[str, Any] = {}
        self.recent_block_timestamps: List[float] = []
        self.sync_quarantines_from_blocklist()

    def sync_quarantines_from_blocklist(self, default_ttl: int = DEFAULT_QUARANTINE_TTL) -> None:
        if os.path.exists(self.blocklist_path):
            try:
                with open(self.blocklist_path, "r", encoding="utf-8") as f:
                    lines = f.readlines()

                synced_ips = []
                for line in lines:
                    line = line.strip()
                    match = re.match(r"^\s*deny\s+([^\s;]+)\s*;\s*$", line)
                    if match:
                        ip_str = match.group(1).strip()
                        try:
                            ipaddress.ip_address(ip_str)
                            if ip_str in ALLOWLIST or not check_allowlist(ip_str).output.get("can_safely_block", True):
                                continue
                            if ip_str not in system_state.active_quarantines:
                                system_state.add_quarantine(ip_str, default_ttl)
                                evt = system_state.get_or_create_event(
                                    "PERSISTENT_BLOCK",
                                    ip_str,
                                    "Ajan açılışında blocklist.conf dosyasından senkronize edildi.",
                                )
                                evt.action_taken = "block_at_gateway"
                                evt.status = "MITIGATED"
                                evt.ttl_remaining = default_ttl
                                synced_ips.append(ip_str)
                        except ValueError:
                            continue

                if synced_ips:
                    system_state.log_thought(
                        "EXECUTOR",
                        f"Karantina senkronizasyonu: {len(synced_ips)} IP ({', '.join(synced_ips)}) takip listesine alındı.",
                        level="INFO",
                    )
            except Exception as e:
                logger.warning("Karantina senkronizasyon hatası: %s", str(e))

        if os.path.exists(self.ratelimit_path):
            try:
                with open(self.ratelimit_path, "r", encoding="utf-8") as f:
                    rl_lines = f.readlines()
                for line in rl_lines:
                    line = line.strip()
                    match = re.match(r"^\s*([^\s;]+)\s+[^;]+;\s*$", line)
                    if match and not line.startswith("#"):
                        ip_str = match.group(1).strip()
                        try:
                            ipaddress.ip_address(ip_str)
                            if ip_str not in system_state.active_rate_limits:
                                system_state.add_rate_limit(ip_str, default_ttl)
                        except ValueError:
                            continue
            except Exception as e:
                logger.warning("Hız sınırlama senkronizasyon hatası: %s", str(e))

    def execute_proposals(self, proposals: List[ActionProposal]) -> Dict[str, Any]:
        result: Dict[str, Any] = {
            "executed_count": 0,
            "errors": [],
            "success": True,
        }
        for p in proposals:
            if not p.approved_by_guardrails:
                continue

            if p.action_type == "block_at_gateway":
                ok = self.block_ip(p.target, p.ttl_seconds, p.reason)
                if not ok:
                    result["errors"].append(f"block_at_gateway ({p.target}) başarısız oldu.")
                    result["success"] = False
                else:
                    result["executed_count"] += 1
            elif p.action_type == "rate_limit":
                ok = self.rate_limit_ip(p.target, p.ttl_seconds, p.reason)
                if not ok:
                    result["errors"].append(f"rate_limit ({p.target}) başarısız oldu.")
                    result["success"] = False
                else:
                    result["executed_count"] += 1
            elif p.action_type == "isolate":
                ok = self.isolate_container(p.target)
                if not ok:
                    result["errors"].append(f"isolate ({p.target}) başarısız oldu.")
                    result["success"] = False
                else:
                    result["executed_count"] += 1
            elif p.action_type == "release":
                ok = self.release_ip(p.target)
                if not ok:
                    result["errors"].append(f"release ({p.target}) başarısız oldu.")
                    result["success"] = False
                else:
                    result["executed_count"] += 1
            elif p.action_type == "restart_service":
                ok = self.restart_container(p.target)
                if not ok:
                    result["errors"].append(f"restart_service ({p.target}) başarısız oldu.")
                    result["success"] = False
                else:
                    result["executed_count"] += 1
            elif p.action_type == "observe":
                result["executed_count"] += 1

        return result

    def block_ip(self, ip: str, ttl_seconds: int, reason: str) -> bool:
        try:
            ipaddress.ip_address(ip.strip())
        except (ValueError, AttributeError):
            err_msg = f"GEÇERSİZ IP: '{ip}' geçerli bir IPv4/IPv6 adresi değil, engelleme reddedildi."
            logger.warning(err_msg)
            system_state.add_red_line_rejection(ip, "block_at_gateway", err_msg)
            return False

        clean_ip = ip.strip()
        if clean_ip in ALLOWLIST or not check_allowlist(clean_ip).output.get("can_safely_block", True):
            err_msg = f"KIRMIZI ÇİZGİ ENGELİ: '{clean_ip}' korumalı altyapı bileşenidir, engelleme iptal edildi!"
            logger.warning(err_msg)
            system_state.add_red_line_rejection(clean_ip, "block_at_gateway", err_msg)
            return False

        if clean_ip in system_state.active_quarantines:
            system_state.add_quarantine(clean_ip, ttl_seconds)
            return True

        now = time.time()
        self.recent_block_timestamps = [t for t in self.recent_block_timestamps if now - t < 60]
        if len(self.recent_block_timestamps) >= 30:
            flood_msg = (
                "KIRMIZI ÇİZGİ ENGELİ: Son 60 saniyede 30 engelleme sınırına ulaşıldı. "
                f"Ağ kararlılığı için {clean_ip} engeli reddedildi."
            )
            logger.warning(flood_msg)
            system_state.add_red_line_rejection(clean_ip, "block_at_gateway", flood_msg)
            return False

        self.recent_block_timestamps.append(now)

        line_to_add = f"deny {clean_ip};\n"
        reload_success = True
        try:
            os.makedirs(os.path.dirname(self.blocklist_path), exist_ok=True)
            existing_content = ""
            if os.path.exists(self.blocklist_path):
                with open(self.blocklist_path, "r", encoding="utf-8") as f:
                    existing_content = f.read()

            if line_to_add not in existing_content:
                with open(self.blocklist_path, "a", encoding="utf-8") as f:
                    f.write(line_to_add)
                reload_success = self._reload_nginx()
                if reload_success:
                    system_state.log_thought(
                        "EXECUTOR",
                        f"EYLEM İCRA EDİLDİ: {clean_ip} adresi Nginx Gateway üzerinde {ttl_seconds}s süresince engellendi.",
                        level="SUCCESS",
                    )
                else:
                    system_state.log_thought(
                        "EXECUTOR",
                        f"KURAL EKLENDİ ANCAK RELOAD BAŞARISIZ: {clean_ip} blocklist'e yazıldı.",
                        level="WARN",
                    )

            system_state.add_quarantine(clean_ip, ttl_seconds)
            evt = system_state.get_or_create_event("THREAT_BLOCK", clean_ip, reason)
            evt.action_taken = "block_at_gateway"
            evt.status = "MITIGATED"
            evt.ttl_remaining = ttl_seconds
            return reload_success
        except Exception as e:
            err_msg = f"IP engelleme hatası ({clean_ip}): {str(e)}"
            logger.warning(err_msg)
            system_state.log_thought("EXECUTOR", err_msg, level="WARN")
            return False

    def release_ip(self, ip: str) -> bool:
        clean_ip = ip.strip()
        reload_success = True
        try:
            if os.path.exists(self.blocklist_path):
                with open(self.blocklist_path, "r", encoding="utf-8") as f:
                    lines = f.readlines()
                new_lines = [line for line in lines if f"deny {clean_ip};" not in line]
                with open(self.blocklist_path, "w", encoding="utf-8") as f:
                    f.writelines(new_lines)
                reload_success = self._reload_nginx()

            for evt in system_state.events.values():
                if evt.target == clean_ip and evt.status in ["OPEN", "MITIGATED"]:
                    evt.status = "CLOSED"

            system_state.log_thought(
                "EXECUTOR",
                f"KARANTİNA SONA ERDİ: {clean_ip} engeli kaldırıldı.",
                level="INFO",
            )
            return reload_success
        except Exception as e:
            logger.warning("IP serbest bırakma hatası (%s): %s", clean_ip, str(e))
            return False

    def rate_limit_ip(self, ip: str, ttl_seconds: int, reason: str) -> bool:
        try:
            ipaddress.ip_address(ip.strip())
        except (ValueError, AttributeError):
            err_msg = f"GEÇERSİZ IP: '{ip}' geçerli bir IPv4/IPv6 adresi değil, hız sınırlaması reddedildi."
            logger.warning(err_msg)
            system_state.add_red_line_rejection(ip, "rate_limit", err_msg)
            return False

        clean_ip = ip.strip()
        if clean_ip in ALLOWLIST or not check_allowlist(clean_ip).output.get("can_safely_block", True):
            err_msg = f"KIRMIZI ÇİZGİ ENGELİ: '{clean_ip}' korumalı altyapı bileşenidir, hız sınırlaması iptal edildi!"
            logger.warning(err_msg)
            system_state.add_red_line_rejection(clean_ip, "rate_limit", err_msg)
            return False

        line_to_add = f"{clean_ip} 1;\n"
        reload_success = True
        try:
            os.makedirs(os.path.dirname(self.ratelimit_path), exist_ok=True)
            existing_content = ""
            if os.path.exists(self.ratelimit_path):
                with open(self.ratelimit_path, "r", encoding="utf-8") as f:
                    existing_content = f.read()

            if line_to_add not in existing_content:
                with open(self.ratelimit_path, "a", encoding="utf-8") as f:
                    f.write(line_to_add)
                reload_success = self._reload_nginx()
                if reload_success:
                    system_state.log_thought(
                        "EXECUTOR",
                        f"HIZ SINIRLAMASI UYGULANDI: {clean_ip} adresi {ttl_seconds}s süresince sınırlandı.",
                        level="SUCCESS",
                    )

            system_state.add_rate_limit(clean_ip, ttl_seconds)
            evt = system_state.get_or_create_event("THREAT_RATELIMIT", clean_ip, reason)
            evt.action_taken = "rate_limit"
            evt.status = "MITIGATED"
            evt.ttl_remaining = ttl_seconds
            return reload_success
        except Exception as e:
            err_msg = f"Hız sınırlama hatası ({clean_ip}): {str(e)}"
            logger.warning(err_msg)
            system_state.log_thought("EXECUTOR", err_msg, level="WARN")
            return False

    def release_rate_limit(self, ip: str) -> bool:
        clean_ip = ip.strip()
        reload_success = True
        try:
            if os.path.exists(self.ratelimit_path):
                with open(self.ratelimit_path, "r", encoding="utf-8") as f:
                    lines = f.readlines()
                new_lines = [line for line in lines if f"{clean_ip} 1;" not in line and f"{clean_ip} " not in line]
                with open(self.ratelimit_path, "w", encoding="utf-8") as f:
                    f.writelines(new_lines)
                reload_success = self._reload_nginx()

            system_state.log_thought(
                "EXECUTOR",
                f"HIZ SINIRI KALDIRILDI: {clean_ip} normal erişim hızına döndürüldü.",
                level="INFO",
            )
            return reload_success
        except Exception as e:
            logger.warning("Hız sınırı kaldırma hatası (%s): %s", clean_ip, str(e))
            return False

    def isolate_container(self, service_name: str) -> bool:
        if service_name in ALLOWLIST or not check_allowlist(service_name).output.get("can_safely_block", True):
            err_msg = f"KIRMIZI ÇİZGİ ENGELİ: '{service_name}' korumalı bir bileşendir, asla izole edilemez!"
            logger.warning(err_msg)
            system_state.add_red_line_rejection(service_name, "isolate", err_msg)
            return False

        system_state.log_thought("EXECUTOR", f"İstemci/konteyner ağdan izole ediliyor: {service_name}", level="WARN")
        isolated = False
        if docker_client:
            try:
                network = docker_client.networks.get("app-net")
                container = None
                try:
                    container = docker_client.containers.get(service_name)
                except Exception:
                    for c in network.containers:
                        ip = c.attrs.get("NetworkSettings", {}).get("Networks", {}).get("app-net", {}).get("IPAddress")
                        if ip == service_name:
                            container = c
                            break

                if container:
                    network.disconnect(container)
                    isolated = True
                    system_state.log_thought(
                        "EXECUTOR",
                        f"KONTEYNER İZOLE EDİLDİ: '{container.name}' ({service_name}) app-net ağından koparıldı.",
                        level="SUCCESS",
                    )
            except Exception as e:
                err_msg = f"Konteyner izolasyon hatası ({service_name}): {str(e)}"
                logger.warning(err_msg)
                system_state.log_thought("EXECUTOR", err_msg, level="WARN")
        else:
            system_state.log_thought("EXECUTOR", f"[MOCK] '{service_name}' ağdan izole edildi.", level="INFO")
            isolated = True

        gateway_blocked = False
        try:
            gateway_blocked = bool(self.block_ip(service_name, DEFAULT_QUARANTINE_TTL, "isolate: çift savunma (gateway deny)"))
        except Exception as e:
            logger.warning("isolate sonrası gateway engeli hatası (%s): %s", service_name, str(e))

        self.last_isolation = {
            "target": service_name,
            "network_disconnect": isolated,
            "gateway_deny": gateway_blocked,
        }
        return isolated or gateway_blocked

    def _reload_nginx(self) -> bool:
        if docker_client:
            try:
                container = docker_client.containers.get(NGINX_CONTAINER_NAME)
                res = container.exec_run("nginx -s reload")
                if res.exit_code != 0:
                    err_msg = f"Docker Nginx reload hatası (çıkış kodu: {res.exit_code})"
                    logger.warning(err_msg)
                    system_state.log_thought("EXECUTOR", err_msg, level="WARN")
                    return False
                return True
            except Exception as e:
                err_msg = f"Docker Nginx reload hatası: {str(e)}"
                logger.warning(err_msg)
                system_state.log_thought("EXECUTOR", err_msg, level="WARN")
                return False
        else:
            err_msg = f"Docker istemcisi mevcut değil. Nginx ({NGINX_CONTAINER_NAME}) reload edilemedi."
            logger.warning(err_msg)
            system_state.log_thought("EXECUTOR", err_msg, level="WARN")
            return False

    def restart_container(self, service_name: str) -> bool:
        system_state.log_thought("EXECUTOR", f"Servis yeniden başlatılıyor: {service_name}", level="WARN")
        if docker_client:
            try:
                container = docker_client.containers.get(service_name)
                container.restart(timeout=5)
                system_state.log_thought("EXECUTOR", f"{service_name} başarıyla yeniden başlatıldı.", level="SUCCESS")
                return True
            except Exception as e:
                err_msg = f"Konteyner yeniden başlatma hatası ({service_name}): {str(e)}"
                logger.warning(err_msg)
                system_state.log_thought("EXECUTOR", err_msg, level="WARN")
                return False
        else:
            system_state.log_thought("EXECUTOR", f"[MOCK] {service_name} yeniden başlatıldı.", level="INFO")
            return True

    def check_health(self) -> None:
        for svc_name, url in SERVICE_HEALTH_TARGETS.items():
            try:
                with httpx.Client(timeout=2.0) as client:
                    resp = client.get(url)
                    system_state.service_health[svc_name] = (resp.status_code == 200)
            except Exception:
                system_state.service_health[svc_name] = False

    def process_quarantines(self) -> None:
        for ip in system_state.check_expired_quarantines():
            self.release_ip(ip)
        for ip in system_state.check_expired_rate_limits():
            self.release_rate_limit(ip)

    def clear_all_blocks(self) -> bool:
        try:
            self.recent_block_timestamps.clear()
            self.last_isolation = {}
            if os.path.exists(self.blocklist_path):
                with open(self.blocklist_path, "w", encoding="utf-8") as f:
                    f.write("# Dynamic IP Blocklist managed autonomously by Defense Agent\n# Format: deny <IP_ADDRESS>;\n")
            if os.path.exists(self.ratelimit_path):
                with open(self.ratelimit_path, "w", encoding="utf-8") as f:
                    f.write("# Dynamic IP Rate Limits\n")
            self._reload_nginx()

            if docker_client:
                try:
                    network = docker_client.networks.get("app-net")
                    for c_name in ["auth-service", "order-service", "payment-service"]:
                        try:
                            c = docker_client.containers.get(c_name)
                            c.reload()
                            c_nets = c.attrs.get("NetworkSettings", {}).get("Networks", {})
                            if "app-net" not in c_nets:
                                network.connect(c)
                        except Exception:
                            pass
                except Exception as e:
                    logger.warning("Konteynerleri ağa geri bağlama hatası: %s", str(e))
            return True
        except Exception as e:
            logger.warning("Blokları temizleme hatası: %s", str(e))
            return False
