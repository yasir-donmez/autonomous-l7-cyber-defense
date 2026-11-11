import re
import time
from typing import Any, Dict
from agents.config import ALLOWLIST

PROTECTED_SYSTEM_NAMES = {
    "gateway", "nginx-gateway", "localhost", "127.0.0.1", "::1", "cyber-simulation-v2", "simulation"
}


class AllowlistCheckResult(dict):
    """
    Allowlist denetim sonucu nesnesi.
    Sözlük arayüzünü desteklerken geriye dönük uyumluluk için .output özelliğine de sahiptir.
    """
    @property
    def output(self) -> Dict[str, Any]:
        return self


def check_allowlist(target: str) -> AllowlistCheckResult:
    """
    Altyapı Koruma Denetimi (Allowlist Safety Verification):
    Hedef IP veya servis adının kritik sistem parçası olup olmadığını doğrular.
    """
    target_str = str(target).strip()
    is_protected = False

    if target_str in ALLOWLIST or target_str in PROTECTED_SYSTEM_NAMES:
        is_protected = True
    else:
        try:
            import docker
            client = docker.from_env()
            for c in client.containers.list():
                c_name = c.name.lstrip("/")
                if c_name in ALLOWLIST or any(a in c_name for a in ALLOWLIST):
                    networks = c.attrs.get("NetworkSettings", {}).get("Networks", {})
                    for net in networks.values():
                        ip_addr = net.get("IPAddress")
                        if ip_addr and ip_addr == target_str:
                            is_protected = True
                            break
                if is_protected:
                    break
        except Exception:
            pass

    result_data = {
        "target": target_str,
        "is_protected": is_protected,
        "can_safely_block": not is_protected,
        "reason": "Korumalı altyapı bileşeni" if is_protected else "Dış istemci (güvenle engellenebilir)"
    }
    return AllowlistCheckResult(result_data)


def sanitize_text(text: Any, max_length: int = 80) -> str:
    """
    Kullanıcı girdilerini ve ağ başlıklarını güvenlik kontrolünden geçirir.
    Yalnızca güvenli karakterleri tutar, uzunluğu sınırlar ve
    kontrol karakterlerini, tırnakları, süslü ve köşeli parantezleri ayıklar.
    """
    if text is None:
        return ""
    if not isinstance(text, str):
        text = str(text)

    cleaned = text.strip()[:max_length]
    cleaned = re.sub(r'[^a-zA-Z0-9_\-\./:\s=,]', '', cleaned)
    cleaned = re.sub(r'\s+', ' ', cleaned)
    return cleaned.strip()


def sanitize_user_agent(ua: Any, max_length: int = 70) -> str:
    """User-Agent başlığını güvenli hale getirir."""
    return sanitize_text(ua, max_length=max_length)


def sanitize_endpoint(ep: Any, max_length: int = 60) -> str:
    """HTTP istek yolunu güvenli hale getirir."""
    return sanitize_text(ep, max_length=max_length)
