import os
import time
import httpx
from typing import List, Optional
from agents.config import (
    BLOCKLIST_FILE_PATH,
    NGINX_CONTAINER_NAME,
    SERVICE_HEALTH_TARGETS,
    ORDER_ADMIN_URL
)
from agents.models import ActionProposal
from agents.state import system_state

# Try importing docker SDK (graceful fallback if not in container or docker not started)
try:
    import docker
    docker_client = docker.from_env()
except Exception:
    docker_client = None

class Executor:
    def __init__(self, blocklist_path: str = BLOCKLIST_FILE_PATH):
        self.blocklist_path = blocklist_path
        self.payment_recovery_counter = 0

    def execute_proposals(self, proposals: List[ActionProposal]):
        for p in proposals:
            if not p.approved_by_guardrails:
                continue

            if p.action_type == "block_at_gateway":
                self.block_ip(p.target, p.ttl_seconds, p.reason)
            elif p.action_type == "release":
                self.release_ip(p.target)
            elif p.action_type == "restart_service":
                self.restart_container(p.target)
            elif p.action_type == "switch_to_backup":
                self.switch_payment_backup(to_backup=True)
            elif p.action_type == "switch_back":
                self.switch_payment_backup(to_backup=False)

    def block_ip(self, ip: str, ttl_seconds: int, reason: str):
        # 1. Update Nginx blocklist configuration file
        line_to_add = f"deny {ip};\n"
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
                self._reload_nginx()
                system_state.log_thought(
                    "EXECUTOR",
                    f"EYLEM İCRA EDİLDİ: {ip} adresi Nginx Gateway üzerinde {ttl_seconds}s süresince engellendi.",
                    level="SUCCESS"
                )
            else:
                system_state.log_thought(
                    "EXECUTOR",
                    f"MÜKERRER ENGEL: {ip} zaten Nginx kuralında aktif, karantina süresi tazelendi.",
                    level="INFO"
                )

            # 3. Add to quarantine state
            system_state.add_quarantine(ip, ttl_seconds)

            # 4. Update Event Lifecycle
            evt = system_state.get_or_create_event("THREAT_BLOCK", ip, reason)
            evt.action_taken = "block_at_gateway"
            evt.status = "MITIGATED"
            evt.ttl_remaining = ttl_seconds


        except Exception as e:
            system_state.log_thought("EXECUTOR", f"IP engelleme hatası ({ip}): {str(e)}", level="WARN")

    def release_ip(self, ip: str):
        try:
            if os.path.exists(self.blocklist_path):
                with open(self.blocklist_path, "r", encoding="utf-8") as f:
                    lines = f.readlines()

                new_lines = [l for l in lines if f"deny {ip};" not in l]

                with open(self.blocklist_path, "w", encoding="utf-8") as f:
                    f.writelines(new_lines)

                self._reload_nginx()

            # Update event status
            for evt in system_state.events.values():
                if evt.target == ip and evt.status in ["OPEN", "MITIGATED"]:
                    evt.status = "CLOSED"

            system_state.log_thought(
                "EXECUTOR",
                f"KARANTİNA SONA ERDİ: {ip} engeli kaldırıldı ve kaynak serbest bırakıldı.",
                level="INFO"
            )
        except Exception as e:
            system_state.log_thought("EXECUTOR", f"IP serbest bırakma hatası: {str(e)}", level="WARN")

    def _reload_nginx(self):
        if docker_client:
            try:
                container = docker_client.containers.get(NGINX_CONTAINER_NAME)
                container.exec_run("nginx -s reload")
            except Exception as e:
                system_state.log_thought("EXECUTOR", f"Docker Nginx reload hatası: {str(e)}", level="WARN")
        else:
            # Standalone / mock reload
            pass

    def restart_container(self, service_name: str):
        system_state.log_thought("EXECUTOR", f"Servis yeniden başlatılıyor: {service_name}", level="WARN")
        if docker_client:
            try:
                container = docker_client.containers.get(service_name)
                container.restart(timeout=5)
                system_state.log_thought("EXECUTOR", f"{service_name} başarıyla yeniden başlatıldı.", level="SUCCESS")
            except Exception as e:
                system_state.log_thought("EXECUTOR", f"Konteyner yeniden başlatma hatası: {str(e)}", level="WARN")
        else:
            system_state.log_thought("EXECUTOR", f"[MOCK] {service_name} yeniden başlatıldı simüle edildi.", level="INFO")

    def switch_payment_backup(self, to_backup: bool):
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
        except Exception as e:
            system_state.log_thought("EXECUTOR", f"Yedek yönlendirme hatası: {str(e)}", level="WARN")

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
        expired_ips = system_state.check_expired_quarantines()
        for ip in expired_ips:
            self.release_ip(ip)
