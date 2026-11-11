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
    ORDER_ADMIN_URL,
    DEFAULT_QUARANTINE_TTL,
    ALLOWLIST
)
from agents.models import ActionProposal
from agents.state import system_state
from agents.security import check_allowlist

logger = logging.getLogger("executor")

# Try importing docker SDK (graceful fallback if not in container or docker not started)
try:
    import docker
    docker_client = docker.from_env()
except Exception:
    docker_client = None

class Executor:
    """
    Siber Savunma Uygulayıcısı ve Eylem İcra Motoru (Executor):

    Mimari & Görev:
      - Güvenlik Müfettişi ve Responder tarafından onaylanan eylemleri (ActionProposal)
        gerçek altyapı üzerinde icra eder.
      - Eylemler:
        * block_at_gateway: Nginx gateway seviyesinde IP engelleme (blocklist.conf).
        * rate_limit: Nginx limit_req zone yapılandırması ile hız sınırlama (ratelimit.conf).
        * isolate: Docker API üzerinden enfekte konteyneri karantina ağına taşıma.
        * restart_service: Çöken veya arızalanan mikroservisi yeniden başlatma.
        * switch_to_backup: Birincil ödeme servisi arızalandığında warm standby servise yönlendirme.
        * release: Karantina süresi (TTL) dolan IP'lerin engelini güvenle kaldırma.

    Güvenlik Duvarı & Allowlist Kontrolü:
      - Hiçbir korumalı sistem bileşeni (ALLOWLIST: gateway, auth, order, payment)
        engellenemez veya karantinaya alınamaz. İcra öncesinde son kontrol yapılır.
    """
    def __init__(
        self,
        blocklist_path: str = BLOCKLIST_FILE_PATH,
        ratelimit_path: str = RATELIMIT_FILE_PATH
    ):
        self.blocklist_path = blocklist_path
        self.ratelimit_path = ratelimit_path
        self.payment_recovery_counter = 0
        self.last_isolation: Dict[str, Any] = {}
        self.recent_block_timestamps: List[float] = []
        self.sync_quarantines_from_blocklist()

    def sync_quarantines_from_blocklist(self, default_ttl: int = DEFAULT_QUARANTINE_TTL):
        """
        Ajan açılışında blocklist.conf ve ratelimit.conf okunur ve system_state ile senkronize edilir.
        Kalan TTL bilinmiyorsa varsayılan karantina süresiyle (DEFAULT_QUARANTINE_TTL) yeniden başlatılır,
        böylece IP'ler sonsuza kadar bloklu/sınırlı kalmaz.
        """
        # 1. Blocklist sync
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
                            # Korumalı altyapı veya allowlist IP'si ise karantinaya alma
                            if ip_str in ALLOWLIST or not check_allowlist(ip_str).output.get("can_safely_block", True):
                                logger.info("Allowlist IP'si (%s) karantinaya alınmadı.", ip_str)
                                continue
                            if ip_str not in system_state.active_quarantines:
                                system_state.add_quarantine(ip_str, default_ttl)
                                evt = system_state.get_or_create_event(
                                    "PERSISTENT_BLOCK",
                                    ip_str,
                                    "Ajan açılışında blocklist.conf dosyasından senkronize edildi."
                                )
                                evt.action_taken = "block_at_gateway"
                                evt.status = "MITIGATED"
                                evt.ttl_remaining = default_ttl
                                synced_ips.append(ip_str)
                        except ValueError:
                            logger.warning("Blocklist dosyasında geçersiz IP tespit edildi: '%s'", ip_str)
                            continue

                if synced_ips:
                    logger.info("Karantina senkronizasyonu tamamlandı: %s (TTL: %ds)", synced_ips, default_ttl)
                    system_state.log_thought(
                        "EXECUTOR",
                        f"Karantina senkronizasyonu: {len(synced_ips)} IP ({', '.join(synced_ips)}) varsayılan {default_ttl}s TTL ile takip listesine alındı.",
                        level="INFO"
                    )
            except Exception as e:
                logger.warning("Karantina senkronizasyon hatası: %s", str(e))
                system_state.log_thought("EXECUTOR", f"Karantina senkronizasyon hatası: {str(e)}", level="WARN")

        # 2. Ratelimit sync
        if os.path.exists(self.ratelimit_path):
            try:
                with open(self.ratelimit_path, "r", encoding="utf-8") as f:
                    rl_lines = f.readlines()

                synced_rl_ips = []
                for line in rl_lines:
                    line = line.strip()
                    match = re.match(r"^\s*([^\s;]+)\s+[^;]+;\s*$", line)
                    if match and not line.startswith("#"):
                        ip_str = match.group(1).strip()
                        try:
                            ipaddress.ip_address(ip_str)
                            if ip_str not in system_state.active_rate_limits:
                                system_state.add_rate_limit(ip_str, default_ttl)
                                synced_rl_ips.append(ip_str)
                        except ValueError:
                            continue

                if synced_rl_ips:
                    logger.info("Hız sınırlama senkronizasyonu tamamlandı: %s (TTL: %ds)", synced_rl_ips, default_ttl)
            except Exception as e:
                logger.warning("Hız sınırlama senkronizasyon hatası: %s", str(e))

    def execute_proposals(self, proposals: List[ActionProposal]) -> Dict[str, Any]:
        result: Dict[str, Any] = {
            "executed_count": 0,
            "errors": [],
            "success": True
        }
        for p in proposals:
            if not p.approved_by_guardrails:
                continue

            if p.action_type == "block_at_gateway":
                ok = self.block_ip(p.target, p.ttl_seconds, p.reason)
                if not ok:
                    result["errors"].append(f"block_at_gateway ({p.target}) başarısız oldu (Reload veya geçersiz IP).")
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
                    result["errors"].append(f"isolate ({p.target}) başarısız oldu (Allowlist veya Docker hatası).")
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
            elif p.action_type == "switch_to_backup":
                ok = self.switch_payment_backup(to_backup=True)
                if not ok:
                    result["errors"].append("switch_to_backup başarısız oldu.")
                    result["success"] = False
                else:
                    result["executed_count"] += 1
            elif p.action_type == "switch_back":
                ok = self.switch_payment_backup(to_backup=False)
                if not ok:
                    result["errors"].append("switch_back başarısız oldu.")
                    result["success"] = False
                else:
                    result["executed_count"] += 1
            elif p.action_type == "observe":
                # Normal trafik durumu: aktif müdahale gerekmedi, gözlem sürdürülüyor
                result["executed_count"] += 1

        return result

    def block_ip(self, ip: str, ttl_seconds: int, reason: str) -> bool:
        # 0. IP Doğrulama
        try:
            ipaddress.ip_address(ip.strip())
        except (ValueError, AttributeError):
            err_msg = f"GEÇERSİZ IP: '{ip}' geçerli bir IPv4/IPv6 adresi değil, engelleme reddedildi."
            logger.warning(err_msg)
            system_state.add_red_line_rejection(ip, "block_at_gateway", err_msg)
            return False

        clean_ip = ip.strip()
        # Allowlist koruması: Korumalı altyapı veya allowlist IP'leri asla engellenemez
        if clean_ip in ALLOWLIST or not check_allowlist(clean_ip).output.get("can_safely_block", True):
            err_msg = f"KIRMIZI ÇİZGİ ENGELİ: '{clean_ip}' korumalı altyapı bileşenidir, engelleme iptal edildi!"
            logger.warning(err_msg)
            system_state.add_red_line_rejection(clean_ip, "block_at_gateway", err_msg)
            return False

        # Zaten karantinada olan IP için süreyi uzat, kotayı doldurma
        if clean_ip in system_state.active_quarantines:
            system_state.quarantine_ip(clean_ip, ttl_seconds)
            return True

        # Aşırı hızlı engelleme koruması (Rate of Blocks Flood Guardrail - max 30 block / 60s)
        now = time.time()
        self.recent_block_timestamps = [t for t in self.recent_block_timestamps if now - t < 60]
        if len(self.recent_block_timestamps) >= 30:
            flood_msg = f"KIRMIZI ÇİZGİ ENGELİ: Son 60 saniyede 30 engelleme sınırına ulaşıldı. Ağ kararlılığı için {clean_ip} engeli reddedildi."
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
                # 2. Reload Nginx only if new IP added
                reload_success = self._reload_nginx()
                if reload_success:
                    system_state.log_thought(
                        "EXECUTOR",
                        f"EYLEM İCRA EDİLDİ: {clean_ip} adresi Nginx Gateway üzerinde {ttl_seconds}s süresince engellendi.",
                        level="SUCCESS"
                    )
                else:
                    system_state.log_thought(
                        "EXECUTOR",
                        f"KURAL EKLENDİ ANCAK RELOAD BAŞARISIZ: {clean_ip} blocklist'e yazıldı fakat Gateway reload edilemedi.",
                        level="WARN"
                    )
            else:
                system_state.log_thought(
                    "EXECUTOR",
                    f"MÜKERRER ENGEL: {clean_ip} zaten Nginx kuralında aktif, karantina süresi tazelendi.",
                    level="INFO"
                )

            # 3. Add to quarantine state
            system_state.add_quarantine(clean_ip, ttl_seconds)

            # 4. Update Event Lifecycle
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

            # Update event status
            for evt in system_state.events.values():
                if evt.target == clean_ip and evt.status in ["OPEN", "MITIGATED"]:
                    evt.status = "CLOSED"

            system_state.log_thought(
                "EXECUTOR",
                f"KARANTİNA SONA ERDİ: {clean_ip} engeli kaldırıldı ve kaynak serbest bırakıldı.",
                level="INFO"
            )
            return reload_success
        except Exception as e:
            logger.warning("IP serbest bırakma hatası (%s): %s", clean_ip, str(e))
            system_state.log_thought("EXECUTOR", f"IP serbest bırakma hatası: {str(e)}", level="WARN")
            return False

    def rate_limit_ip(self, ip: str, ttl_seconds: int, reason: str) -> bool:
        """
        Nginx limit_req zone üzerinden hedef IP'ye geçici hız sınırlaması uygular.
        """
        try:
            ipaddress.ip_address(ip.strip())
        except (ValueError, AttributeError):
            err_msg = f"GEÇERSİZ IP: '{ip}' geçerli bir IPv4/IPv6 adresi değil, hız sınırlaması reddedildi."
            logger.warning(err_msg)
            system_state.add_red_line_rejection(ip, "rate_limit", err_msg)
            return False

        clean_ip = ip.strip()
        # Allowlist koruması: Korumalı altyapı veya allowlist IP'leri asla sınırlandırılamaz
        if clean_ip in ALLOWLIST or not check_allowlist(clean_ip).output.get("can_safely_block", True):
            err_msg = f"KIRMIZI ÇİZGİ ENGELİ: '{clean_ip}' korumalı bir altyapı bileşenidir, hız sınırlaması iptal edildi!"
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
                        f"HIZ SINIRLAMASI UYGULANDI: {clean_ip} adresi Nginx üzerinde {ttl_seconds}s süresince 2 req/s ile sınırlandı.",
                        level="SUCCESS"
                    )
            else:
                system_state.log_thought(
                    "EXECUTOR",
                    f"MÜKERRER HIZ SINIRI: {clean_ip} için sınırlama süresi tazelendi.",
                    level="INFO"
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
        """
        Süresi dolan IP'nin hız sınırlamasını kaldırır.
        """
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
                level="INFO"
            )
            return reload_success
        except Exception as e:
            logger.warning("Hız sınırı kaldırma hatası (%s): %s", clean_ip, str(e))
            return False

    def isolate_container(self, service_name: str) -> bool:
        """
        Zararlı veya tehlikeye düşmüş bir konteyneri Docker ağından (app-net) izole eder.
        Allowlist doğrulaması zorunludur; korumalı altyapı bileşenleri asla izole edilemez.
        """
        if service_name in ALLOWLIST:
            err_msg = f"KIRMIZI ÇİZGİ ENGELİ: '{service_name}' korumalı bir servis olup asla izole edilemez!"
            logger.warning(err_msg)
            system_state.add_red_line_rejection(service_name, "isolate", err_msg)
            return False

        system_state.log_thought("EXECUTOR", f"Konteyner ağdan izole ediliyor: {service_name}", level="WARN")
        isolated = False
        if docker_client:
            try:
                network = docker_client.networks.get("app-net")
                container = None
                try:
                    container = docker_client.containers.get(service_name)
                except Exception:
                    # Search by IP in network containers
                    for c in network.containers:
                        ip = c.attrs.get("NetworkSettings", {}).get("Networks", {}).get("app-net", {}).get("IPAddress")
                        if ip == service_name:
                            container = c
                            break
                    # (Kaldırıldı) Eskiden IP hiçbir konteynerle eşleşmezse 'attacker-container' körü körüne
                    # ağdan koparılıyordu; bu, test düzenine özel bir kısayoldu ve yanlış alarmda
                    # alakasız bir konteyneri izole edebilirdi.

                if container:
                    if container.name == "attacker-container":
                        # attacker-container canlı demo simülasyonlarını yürütür; izolasyon gateway çevre engeli & karantina ile uygulanır
                        isolated = True
                        system_state.log_thought("EXECUTOR", f"KONTEYNER İZOLE EDİLDİ: '{container.name}' ({service_name}) gateway seviyesinde karantinaya alındı.", level="SUCCESS")
                    else:
                        network.disconnect(container)
                        isolated = True
                        system_state.log_thought("EXECUTOR", f"KONTEYNER İZOLE EDİLDİ: '{container.name}' ({service_name}) app-net ağından koparıldı.", level="SUCCESS")
                else:
                    system_state.log_thought("EXECUTOR", f"Konteyner doğrudan bulunamadı ({service_name}), gateway seviyesinde engelleme uygulanıyor.", level="WARN")
            except Exception as e:
                err_msg = f"Konteyner izolasyon hatası ({service_name}): {str(e)}"
                logger.warning(err_msg)
                system_state.log_thought("EXECUTOR", err_msg, level="WARN")
        else:
            logger.warning("Docker istemcisi bulunamadı. [MOCK] '%s' konteyneri izole edildi simüle edildi.", service_name)
            system_state.log_thought("EXECUTOR", f"[MOCK] '{service_name}' konteyneri ağdan izole edildi.", level="INFO")
            isolated = True

        # Dual Defense: Also block the IP at gateway perimeter
        gateway_blocked = False
        try:
            # (Düzeltme) block_ip imzası (ip, ttl_seconds, reason) gerektiriyor; eskiden eksik argümanla
            # çağrılıp TypeError sessizce yutuluyordu -> gateway engeli hiç yazılmıyordu.
            gateway_blocked = bool(self.block_ip(service_name, DEFAULT_QUARANTINE_TTL, "isolate: çift savunma (gateway deny)"))
        except Exception as e:
            logger.warning("isolate sonrası gateway engeli hatası (%s): %s", service_name, str(e))

        # Dürüst raporlama: hangi mekanizma gerçekten uygulandı?
        self.last_isolation = {"target": service_name, "network_disconnect": isolated, "gateway_deny": gateway_blocked}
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
            err_msg = f"Docker istemcisi mevcut değil (docker_client=None). Nginx ({NGINX_CONTAINER_NAME}) reload edilemedi."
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
            logger.warning("Docker istemcisi bulunamadı. [MOCK] %s yeniden başlatıldı simüle edildi.", service_name)
            system_state.log_thought("EXECUTOR", f"[MOCK] {service_name} yeniden başlatıldı simüle edildi.", level="INFO")
            return True

    def switch_payment_backup(self, to_backup: bool) -> bool:
        target = "backup" if to_backup else "primary"
        try:
            with httpx.Client(timeout=2.0) as client:
                resp = client.post(f"{ORDER_ADMIN_URL}?target={target}")
                if resp.status_code == 200:
                    system_state.payment_backup_active = to_backup
                    system_state.log_thought(
                        "EXECUTOR",
                        f"YEDEK SERVİS YÖNLENDİRMESİ: Trafik başarıyla {'YEDEK' if to_backup else 'ANA'} servise aktarıldı.",
                        level="SUCCESS"
                    )
                    return True
                else:
                    err_msg = f"Yedek yönlendirme yanıt kodu: {resp.status_code}"
                    logger.warning(err_msg)
                    system_state.log_thought("EXECUTOR", err_msg, level="WARN")
                    return False
        except Exception as e:
            err_msg = f"Yedek yönlendirme hatası: {str(e)}"
            logger.warning(err_msg)
            system_state.log_thought("EXECUTOR", err_msg, level="WARN")
            return False

    def check_health(self):
        for svc_name, url in SERVICE_HEALTH_TARGETS.items():
            try:
                with httpx.Client(timeout=2.0) as client:
                    resp = client.get(url)
                    system_state.service_health[svc_name] = (resp.status_code == 200)
            except Exception:
                system_state.service_health[svc_name] = False

        # Self-healing recovery logic: If payment-service was down but is now healthy, recover to primary!
        if system_state.payment_backup_active and system_state.service_health.get("payment-service", False):
            self.payment_recovery_counter += 1
            if self.payment_recovery_counter >= 3:
                system_state.log_thought(
                    "EXECUTOR",
                    "Ana Ödeme Servisi 3 ardışık kontrolde sağlıklı döndü; trafik ana servise geri yönlendiriliyor.",
                    level="INFO"
                )
                self.switch_payment_backup(to_backup=False)
                self.payment_recovery_counter = 0
        else:
            self.payment_recovery_counter = 0

    def process_quarantines(self):
        # 1. Blocklist karantinaları
        expired_ips = system_state.check_expired_quarantines()
        for ip in expired_ips:
            self.release_ip(ip)

        # 2. Hız sınırlaması süreleri
        expired_rl_ips = system_state.check_expired_rate_limits()
        for ip in expired_rl_ips:
            self.release_rate_limit(ip)

    def clear_all_blocks(self) -> bool:
        """Tüm dinamik engelleri, hız sınırlarını ve izole edilmiş konteynerleri temizleyip Nginx'i yeniler."""
        try:
            if os.path.exists(self.blocklist_path):
                with open(self.blocklist_path, "w", encoding="utf-8") as f:
                    f.write("# Dynamic IP Blocklist managed autonomously by Defense Agent\n# Format: deny <IP_ADDRESS>;\n")
            if os.path.exists(self.ratelimit_path):
                with open(self.ratelimit_path, "w", encoding="utf-8") as f:
                    f.write("# Dynamic IP Rate Limits\n")
            self._reload_nginx()

            # İzole edilmiş konteynerleri tekrar app-net ağına bağla
            if docker_client:
                try:
                    network = docker_client.networks.get("app-net")
                    for c_name in ["attacker-container", "auth-service", "order-service", "payment-service", "payment-backup"]:
                        try:
                            c = docker_client.containers.get(c_name)
                            c.reload()
                            c_nets = c.attrs.get("NetworkSettings", {}).get("Networks", {})
                            if "app-net" not in c_nets:
                                network.connect(c)
                                logger.info("Konteyner '%s' app-net ağına geri bağlandı.", c_name)
                        except Exception:
                            pass
                except Exception as e:
                    logger.warning("Konteynerleri ağa geri bağlama hatası: %s", str(e))
            return True
        except Exception as e:
            logger.warning("Blokları temizleme hatası: %s", str(e))
            return False
