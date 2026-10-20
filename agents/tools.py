import time
import httpx
from typing import Dict, Any, List
from agents.config import ALLOWLIST, SERVICE_HEALTH_TARGETS
from agents.state import system_state
from agents.models import ToolCallRecord

class SecurityInvestigationTools:
    """
    Real Python Tools executable by AI Agents during active threat investigations.
    """

    @staticmethod
    def inspect_ip_payloads(ip: str, limit: int = 5) -> ToolCallRecord:
        """
        Adli İnceleme Aracı (Forensic Inspection):
        Verilen IP adresinin attığı en son ham HTTP isteklerini inceler (URI, HTTP Method, HTTP Status, User-Agent).
        """
        t0 = time.time()
        matching_reqs = []
        for req in reversed(system_state.raw_requests_buffer):
            if req.get("remote_addr") == ip:
                matching_reqs.append({
                    "method": req.get("request_method", "GET"),
                    "uri": req.get("request_uri", "/"),
                    "status": req.get("status", 200),
                    "user_agent": req.get("http_user_agent", "unknown"),
                    "time": req.get("time_local", "")
                })
                if len(matching_reqs) >= limit:
                    break

        dur_ms = round((time.time() - t0) * 1000, 2)
        result = {
            "target_ip": ip,
            "inspected_count": len(matching_reqs),
            "recent_requests": matching_reqs,
            "has_auth_payloads": any("/auth" in r["uri"] for r in matching_reqs),
            "common_status_codes": list(set(r["status"] for r in matching_reqs)),
            "detected_user_agents": list(set(r["user_agent"] for r in matching_reqs))
        }

        return ToolCallRecord(
            tool_name="inspect_ip_payloads",
            arguments={"ip": ip, "limit": limit},
            output=result,
            duration_ms=dur_ms
        )

    @staticmethod
    def query_ip_history(ip: str, lookback_seconds: int = 30) -> ToolCallRecord:
        """
        Sabıka Kaydı Aracı (IP Behavioral History):
        IP'nin son X saniyedeki toplam hareketlerini, hata sıklığını ve hedef çeşitliliğini sorgular.
        """
        t0 = time.time()
        total_requests = 0
        error_count = 0
        auth_fail_count = 0
        endpoints_visited = set()

        for w in system_state.window_history[-10:]:
            for ip_stat in w.top_ips:
                if ip_stat.ip == ip:
                    total_requests += ip_stat.req_count
                    auth_fail_count += ip_stat.auth_fail_count
                    error_count += ip_stat.error_count

        dur_ms = round((time.time() - t0) * 1000, 2)
        result = {
            "target_ip": ip,
            "lookback_windows": min(len(system_state.window_history), 10),
            "cumulative_requests": total_requests,
            "cumulative_errors": error_count,
            "cumulative_auth_fails": auth_fail_count,
            "is_persistent_attacker": total_requests >= 20 and (auth_fail_count / max(total_requests, 1)) > 0.5
        }

        return ToolCallRecord(
            tool_name="query_ip_history",
            arguments={"ip": ip, "lookback_seconds": lookback_seconds},
            output=result,
            duration_ms=dur_ms
        )

    @staticmethod
    def check_service_latency(service_name: str) -> ToolCallRecord:
        """
        Sistem Darbe / Gecikme Ölçer (Service Stress & Latency Probe):
        Hedef mikroservise HTTP GET /health isteği gönderip gerçek yanıt süresini (ms) ölçer.
        """
        t0 = time.time()
        url = SERVICE_HEALTH_TARGETS.get(service_name, f"http://{service_name}:8000/health")
        
        latency_ms = 0.0
        status_code = 0
        is_healthy = False

        try:
            start_ping = time.time()
            resp = httpx.get(url, timeout=2.0)
            latency_ms = round((time.time() - start_ping) * 1000, 1)
            status_code = resp.status_code
            is_healthy = (status_code == 200)
        except Exception:
            latency_ms = 2000.0
            status_code = 503
            is_healthy = False

        dur_ms = round((time.time() - t0) * 1000, 2)
        result = {
            "service_name": service_name,
            "status_code": status_code,
            "latency_ms": latency_ms,
            "is_healthy": is_healthy,
            "is_under_stress": latency_ms > 200.0 or not is_healthy
        }

        return ToolCallRecord(
            tool_name="check_service_latency",
            arguments={"service_name": service_name},
            output=result,
            duration_ms=dur_ms
        )

    @staticmethod
    def check_allowlist(target: str) -> ToolCallRecord:
        """
        Altyapı Koruma Denetimi (Allowlist Safety Verification):
        Hedef IP veya servis adının kritik sistem parçası olup olmadığını doğrular.
        """
        t0 = time.time()
        is_protected = (target in ALLOWLIST) or (target in ["gateway", "nginx-gateway", "localhost", "127.0.0.1"])
        dur_ms = round((time.time() - t0) * 1000, 2)

        result = {
            "target": target,
            "is_protected": is_protected,
            "can_safely_block": not is_protected,
            "reason": "Korumalı altyapı bileşeni" if is_protected else "Dış istemci (güvenle engellenebilir)"
        }

        return ToolCallRecord(
            tool_name="check_allowlist",
            arguments={"target": target},
            output=result,
            duration_ms=dur_ms
        )
