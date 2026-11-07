import time
import httpx
from agents.config import ALLOWLIST, SERVICE_HEALTH_TARGETS, SENSITIVE_ENDPOINTS
from agents.state import system_state
from agents.models import ToolCallRecord
from agents.security import sanitize_text, sanitize_user_agent, sanitize_endpoint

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
            req_ip = req.get("x_forwarded_for") or req.get("http_x_forwarded_for")
            if req_ip and req_ip != "-" and str(req_ip).strip():
                req_ip = str(req_ip).split(",")[0].strip()
            else:
                req_ip = req.get("remote_addr")
            if req_ip == ip:
                matching_reqs.append({
                    "method": sanitize_text(req.get("request_method", "GET"), max_length=10),
                    "uri": sanitize_endpoint(req.get("request_uri", "/")),
                    "status": int(req.get("status", 200)),
                    "user_agent": sanitize_user_agent(req.get("http_user_agent", "unknown")),
                    "time": sanitize_text(req.get("time_local", ""), max_length=30)
                })
                if len(matching_reqs) >= limit:
                    break

        dur_ms = round((time.time() - t0) * 1000, 2)
        safe_user_agents = [
            sanitize_user_agent(ua)
            for ua in list(set(r["user_agent"] for r in matching_reqs))[:5]
        ]
        result = {
            "target_ip": sanitize_text(ip, max_length=45),
            "inspected_count": len(matching_reqs),
            "recent_requests": matching_reqs,
            "has_auth_payloads": any("/auth" in r["uri"] for r in matching_reqs),
            "common_status_codes": list(set(r["status"] for r in matching_reqs)),
            "detected_user_agents": safe_user_agents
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
        target_str = str(target).strip()
        is_protected = False

        if target_str in ALLOWLIST or target_str in [
            "gateway", "nginx-gateway", "localhost", "127.0.0.1", "::1", "locust", "locust-traffic"
        ]:
            is_protected = True
        else:
            # Check if target matches IP of any allowlisted docker container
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

        dur_ms = round((time.time() - t0) * 1000, 2)

        result = {
            "target": target_str,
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

    @staticmethod
    def get_window_history(lookback_windows: int = 5, ip: str = "") -> ToolCallRecord:
        """
        Pencere Geçmişi Aracı (Traffic Window History):
        Son N penceredeki trafik seyri (RPS, hata oranı, istek sayısı) ve belirtildiyse hedef IP'nin aktivitesini sorgular.
        """
        t0 = time.time()
        windows = system_state.get_recent_windows(lookback_windows)
        history = []
        for w in windows:
            entry = {
                "window_start": w.window_start,
                "total_requests": w.total_requests,
                "req_per_sec": round(w.req_per_sec, 1),
                "error_rate": round(w.error_rate, 2),
                "auth_fail_rate": round(w.auth_fail_rate, 2),
                "unique_ips": w.unique_ips
            }
            if ip:
                ip_stat = next((i for i in w.top_ips if i.ip == ip), None)
                if ip_stat:
                    entry["target_ip_requests"] = ip_stat.req_count
                    entry["target_ip_auth_fails"] = ip_stat.auth_fail_count
            history.append(entry)

        dur_ms = round((time.time() - t0) * 1000, 2)
        return ToolCallRecord(
            tool_name="get_window_history",
            arguments={"lookback_windows": lookback_windows, "ip": ip},
            output={"history": history, "window_count": len(history)},
            duration_ms=dur_ms
        )

    @staticmethod
    def get_current_window() -> ToolCallRecord:
        """
        Anlık Durum Teyit Aracı (Live Window State Verification):
        Karar vermeden hemen önce ağ trafiğinin en güncel canlı pencere istatistiklerini sorgular.
        """
        t0 = time.time()
        latest = system_state.window_history[-1] if system_state.window_history else None
        if latest:
            out = {
                "timestamp": latest.timestamp,
                "total_requests": latest.total_requests,
                "req_per_sec": round(latest.req_per_sec, 1),
                "unique_ips": latest.unique_ips,
                "error_rate": round(latest.error_rate, 2),
                "auth_fail_rate": round(latest.auth_fail_rate, 2),
                "top_ips": [
                    {"ip": s.ip, "req_count": s.req_count, "auth_fail_count": s.auth_fail_count}
                    for s in latest.top_ips[:3]
                ]
            }
        else:
            out = {"status": "Henüz pencere verisi yok"}

        dur_ms = round((time.time() - t0) * 1000, 2)
        return ToolCallRecord(
            tool_name="get_current_window",
            arguments={},
            output=out,
            duration_ms=dur_ms
        )

    @staticmethod
    def get_recent_traffic_summary() -> ToolCallRecord:
        """
        Son Trafik Özeti Aracı:
        Son karardan bu yana veya son 30 saniyedeki toplam istek, ortalama/zirve RPS ve saldırgan ipuçlarını sorgular.
        """
        t0 = time.time()
        summary = system_state.get_traffic_summary(system_state.last_decision_timestamp)
        dur_ms = round((time.time() - t0) * 1000, 2)
        return ToolCallRecord(
            tool_name="get_recent_traffic_summary",
            arguments={},
            output=summary,
            duration_ms=dur_ms
        )

    @staticmethod
    def check_beaconing(ip: str) -> ToolCallRecord:
        """
        Aralık Düzenliliği & C2 Beaconing Analiz Aracı:
        IP'nin istekleri arasındaki zaman aralıklarını inceler.
        Düşük varyanslı sabit periyot (jitter az) varsa C2 beaconing sinyali tespit eder.
        Meşru izleme, Locust ve health check trafiği korumalıdır (False Positive koruması).
        """
        t0 = time.time()
        clean_ip = sanitize_text(str(ip).strip(), max_length=45)

        # 1. False Positive Protection: Allowlist / Monitoring check
        if clean_ip in ALLOWLIST or clean_ip in ["gateway", "localhost", "127.0.0.1", "::1"]:
            dur_ms = round((time.time() - t0) * 1000, 2)
            return ToolCallRecord(
                tool_name="check_beaconing",
                arguments={"ip": clean_ip},
                output={
                    "ip": clean_ip,
                    "verdict": "LEGITIMATE_MONITORING_OR_BENIGN",
                    "is_periodic": False,
                    "periodicity_score": 0.0,
                    "reason": "Korumalı sistem altyapısı veya meşru servis; beaconing sayılmaz."
                },
                duration_ms=dur_ms
            )

        # 2. Extract matching requests and timestamps from raw requests buffer
        timestamps = []
        user_agents = []
        for req in reversed(system_state.raw_requests_buffer):
            req_ip = req.get("x_forwarded_for") or req.get("http_x_forwarded_for")
            if req_ip and req_ip != "-" and str(req_ip).strip():
                req_ip = str(req_ip).split(",")[0].strip()
            else:
                req_ip = req.get("remote_addr")

            if req_ip == clean_ip:
                ua = str(req.get("http_user_agent", "")).lower()
                user_agents.append(ua)
                t_val = req.get("timestamp")
                if t_val is None:
                    iso_str = req.get("time_local")
                    if iso_str:
                        try:
                            from datetime import datetime
                            t_val = datetime.fromisoformat(iso_str.replace("Z", "+00:00")).timestamp()
                        except Exception:
                            t_val = None
                if t_val is not None:
                    timestamps.append(t_val)
                if len(timestamps) >= 30:
                    break

        # 3. Check for Locust or Health Check User-Agents (False-Positive Prevention)
        is_monitoring = any("locust" in ua or "healthcheck" in ua or "prometheus" in ua for ua in user_agents)
        if is_monitoring:
            dur_ms = round((time.time() - t0) * 1000, 2)
            return ToolCallRecord(
                tool_name="check_beaconing",
                arguments={"ip": clean_ip},
                output={
                    "ip": clean_ip,
                    "verdict": "LEGITIMATE_MONITORING_OR_BENIGN",
                    "is_periodic": False,
                    "periodicity_score": 0.0,
                    "reason": "Locust yük testi veya sağlık izleme aracı; zararlı beaconing değildir."
                },
                duration_ms=dur_ms
            )

        # 4. Interval statistical analysis
        timestamps.sort()
        if len(timestamps) >= 4:
            intervals = [timestamps[i] - timestamps[i - 1] for i in range(1, len(timestamps))]
            valid_intervals = [dt for dt in intervals if dt > 0.001]
            if len(valid_intervals) >= 3:
                mean_int = sum(valid_intervals) / len(valid_intervals)
                if 0.05 <= mean_int <= 15.0:
                    var_int = sum((x - mean_int) ** 2 for x in valid_intervals) / len(valid_intervals)
                    std_dev = var_int ** 0.5
                    cv = std_dev / mean_int if mean_int > 0 else 1.0
                    if cv < 0.25:  # Jitter çok düşük -> periyodik sinyal
                        score = round(max(0.0, min(1.0, 1.0 - cv)), 2)
                        dur_ms = round((time.time() - t0) * 1000, 2)
                        return ToolCallRecord(
                            tool_name="check_beaconing",
                            arguments={"ip": clean_ip},
                            output={
                                "ip": clean_ip,
                                "verdict": "BEACONING_DETECTED",
                                "is_periodic": True,
                                "periodicity_score": score,
                                "mean_interval_sec": round(mean_int, 3),
                                "std_dev_sec": round(std_dev, 3),
                                "sample_count": len(timestamps),
                                "details": f"Düşük jitter (CV: %{int(cv*100)}) ve sabit aralıklı ({mean_int:.2f}s) C2 beaconing tespit edildi."
                            },
                            duration_ms=dur_ms
                        )

        dur_ms = round((time.time() - t0) * 1000, 2)
        return ToolCallRecord(
            tool_name="check_beaconing",
            arguments={"ip": clean_ip},
            output={
                "ip": clean_ip,
                "verdict": "RANDOM_OR_CLEAN",
                "is_periodic": False,
                "periodicity_score": 0.0,
                "sample_count": len(timestamps),
                "details": "İstek aralıklarında belirgin periyodik beaconing kalıbı görülmedi."
            },
            duration_ms=dur_ms
        )

    @staticmethod
    def check_data_volume(ip: str) -> ToolCallRecord:
        """
        Veri Hacmi ve Sızdırma (Exfiltration) Tespit Aracı:
        Hedef IP'nin çektiği toplam ve ortalama veri yanıt boyutunu ölçer.
        Taban çizgisinin (350 byte) üzerindeki aşırı büyük yanıtları analiz eder.
        """
        t0 = time.time()
        clean_ip = sanitize_text(str(ip).strip(), max_length=45)

        total_bytes = 0
        req_count = 0
        endpoints = []

        for req in reversed(system_state.raw_requests_buffer):
            req_ip = req.get("x_forwarded_for") or req.get("http_x_forwarded_for")
            if req_ip and req_ip != "-" and str(req_ip).strip():
                req_ip = str(req_ip).split(",")[0].strip()
            else:
                req_ip = req.get("remote_addr")

            if req_ip == clean_ip:
                b = int(req.get("bytes_sent") or req.get("body_bytes_sent", 0))
                total_bytes += b
                req_count += 1
                endpoints.append(sanitize_endpoint(req.get("request_uri", "/")))
                if req_count >= 50:
                    break

        avg_bytes = round(total_bytes / req_count, 1) if req_count > 0 else 0.0
        dyn_baseline = getattr(system_state, "baseline_payload_bytes", 1500.0)
        ratio = round(avg_bytes / dyn_baseline, 1) if dyn_baseline > 0 else 1.0
        has_sens_tool = any(sep in endpoints for sep in SENSITIVE_ENDPOINTS)
        is_exfil = (ratio >= 5.0 and avg_bytes >= 15000.0) or (has_sens_tool and avg_bytes >= 8000.0)

        dur_ms = round((time.time() - t0) * 1000, 2)
        result = {
            "ip": clean_ip,
            "verdict": "EXFILTRATION_DETECTED" if is_exfil else "NORMAL_VOLUME",
            "total_bytes_transferred": total_bytes,
            "avg_bytes_per_request": avg_bytes,
            "baseline_avg_bytes": dyn_baseline,
            "volume_ratio": ratio,
            "exfiltration_suspected": is_exfil,
            "details": f"Taban çizgisinin {ratio} katı veri hacmi aktarıldı." if is_exfil else "Veri hacmi normal eşikler dahilinde."
        }
        return ToolCallRecord(
            tool_name="check_data_volume",
            arguments={"ip": clean_ip},
            output=result,
            duration_ms=dur_ms
        )

    @staticmethod
    def check_lateral_movement(ip: str) -> ToolCallRecord:
        """
        Yanal Hareket (Lateral Movement / Internal Reconnaissance) Aracı:
        Hedef IP'nin iç ağ servisleri ve uç noktalar arasındaki erişim çeşitliliğini sorgular.
        """
        t0 = time.time()
        clean_ip = sanitize_text(str(ip).strip(), max_length=45)

        accessed_endpoints = set()
        services_probed = set()

        for req in reversed(system_state.raw_requests_buffer):
            req_ip = req.get("x_forwarded_for") or req.get("http_x_forwarded_for")
            if req_ip and req_ip != "-" and str(req_ip).strip():
                req_ip = str(req_ip).split(",")[0].strip()
            else:
                req_ip = req.get("remote_addr")

            if req_ip == clean_ip:
                uri = req.get("request_uri", "/")
                base = uri.split("?")[0]
                accessed_endpoints.add(sanitize_endpoint(base))
                parts = [p for p in base.strip("/").split("/") if p]
                if parts:
                    services_probed.add(parts[0])

        is_lateral = len(services_probed) >= 3 or len(accessed_endpoints) >= 5
        dur_ms = round((time.time() - t0) * 1000, 2)

        result = {
            "ip": clean_ip,
            "verdict": "LATERAL_MOVEMENT_DETECTED" if is_lateral else "NORMAL_ACCESS",
            "unique_endpoints_count": len(accessed_endpoints),
            "probed_services": sorted(list(services_probed)),
            "is_lateral_probe": is_lateral,
            "details": f"{len(services_probed)} farklı iç servis alanı tarandı." if is_lateral else "Erişim deseni olağan sınırlarda."
        }
        return ToolCallRecord(
            tool_name="check_lateral_movement",
            arguments={"ip": clean_ip},
            output=result,
            duration_ms=dur_ms
        )


class AgentTool:
    """
    Kayıtlı Ajan Aracı Tanımı (Tool Registry Entry).
    Ad, açıklama, parametre şeması, tür (read/write) ve çalıştırıcı fonksiyon içerir.
    """
    def __init__(
        self,
        name: str,
        description: str,
        parameters: dict,
        tool_type: str,
        func: callable
    ):
        self.name = name
        self.description = description
        self.parameters = parameters
        self.tool_type = tool_type  # "read" or "write"
        self.func = func

    def to_schema(self) -> dict:
        return {
            "name": self.name,
            "description": self.description,
            "parameters": self.parameters,
            "tool_type": self.tool_type
        }


# --- Tool Registry Definitions ---

TOOL_INSPECT_IP_PAYLOADS = AgentTool(
    name="inspect_ip_payloads",
    description="Verilen IP adresinin en son attığı ham HTTP isteklerini (URI, Method, Status, User-Agent) adli olarak inceler.",
    parameters={
        "type": "object",
        "properties": {
            "ip": {"type": "string", "description": "İncelenecek hedef IP adresi"},
            "limit": {"type": "integer", "description": "Maksimum incelenecek istek sayısı (varsayılan: 5)", "default": 5}
        },
        "required": ["ip"]
    },
    tool_type="read",
    func=SecurityInvestigationTools.inspect_ip_payloads
)

TOOL_QUERY_IP_HISTORY = AgentTool(
    name="query_ip_history",
    description="Hedef IP adresinin geçmiş pencerelerdeki toplam istek, hata ve yetki hatası sabıkasını sorgular.",
    parameters={
        "type": "object",
        "properties": {
            "ip": {"type": "string", "description": "Sorgulanacak hedef IP adresi"},
            "lookback_seconds": {"type": "integer", "description": "Geriye dönük sorgu süresi", "default": 30}
        },
        "required": ["ip"]
    },
    tool_type="read",
    func=SecurityInvestigationTools.query_ip_history
)

TOOL_CHECK_SERVICE_LATENCY = AgentTool(
    name="check_service_latency",
    description="Mikroservislerin (auth-service, order-service, payment-service) HTTP /health yanıt süresini (ms) ve stres durumunu ölçer.",
    parameters={
        "type": "object",
        "properties": {
            "service_name": {
                "type": "string",
                "enum": ["auth-service", "order-service", "payment-service", "payment-backup"],
                "description": "Ölçülecek mikroservis adı"
            }
        },
        "required": ["service_name"]
    },
    tool_type="read",
    func=SecurityInvestigationTools.check_service_latency
)

TOOL_CHECK_ALLOWLIST = AgentTool(
    name="check_allowlist",
    description="Hedef IP veya servis adının korumalı sistem altyapı bileşeni olup olmadığını doğrular (can_safely_block kontrolü).",
    parameters={
        "type": "object",
        "properties": {
            "target": {"type": "string", "description": "Doğrulanacak IP veya servis adı"}
        },
        "required": ["target"]
    },
    tool_type="read",
    func=SecurityInvestigationTools.check_allowlist
)

TOOL_GET_WINDOW_HISTORY = AgentTool(
    name="get_window_history",
    description="Son N penceredeki trafik trendini (RPS, hata oranı, tekil IP) ve opsiyonel hedef IP aktivitesini sorgular.",
    parameters={
        "type": "object",
        "properties": {
            "lookback_windows": {"type": "integer", "description": "Geriye dönük pencere sayısı (varsayılan: 5)", "default": 5},
            "ip": {"type": "string", "description": "Filtrelenecek opsiyonel hedef IP", "default": ""}
        }
    },
    tool_type="read",
    func=SecurityInvestigationTools.get_window_history
)

TOOL_GET_CURRENT_WINDOW = AgentTool(
    name="get_current_window",
    description="Karar vermeden hemen önce en güncel canlı pencere istatistiklerini teyit etmek için sorgular.",
    parameters={
        "type": "object",
        "properties": {}
    },
    tool_type="read",
    func=SecurityInvestigationTools.get_current_window
)

TOOL_GET_RECENT_TRAFFIC_SUMMARY = AgentTool(
    name="get_recent_traffic_summary",
    description="Son karardan bu yana veya son 30 saniyedeki toplam istek, ortalama/zirve RPS ve şüpheli IP özetini sorgular.",
    parameters={
        "type": "object",
        "properties": {}
    },
    tool_type="read",
    func=SecurityInvestigationTools.get_recent_traffic_summary
)

TOOL_CHECK_BEACONING = AgentTool(
    name="check_beaconing",
    description="Hedef IP'nin istek aralıklarını inceleyerek sabit periyotlu (düşük jitter) C2 beaconing sinyali olup olmadığını tespit eder.",
    parameters={
        "type": "object",
        "properties": {
            "ip": {"type": "string", "description": "İncelenecek IP adresi"}
        },
        "required": ["ip"]
    },
    tool_type="read",
    func=SecurityInvestigationTools.check_beaconing
)

TOOL_CHECK_DATA_VOLUME = AgentTool(
    name="check_data_volume",
    description="Hedef IP'nin çektiği toplam ve ortalama yanıt boyutunu taban çizgisine göre karşılaştırarak veri sızdırma (exfiltration) olup olmadığını denetler.",
    parameters={
        "type": "object",
        "properties": {
            "ip": {"type": "string", "description": "İncelenecek IP adresi"}
        },
        "required": ["ip"]
    },
    tool_type="read",
    func=SecurityInvestigationTools.check_data_volume
)

TOOL_CHECK_LATERAL_MOVEMENT = AgentTool(
    name="check_lateral_movement",
    description="Hedef IP'nin iç mikroservis uç noktaları arasında yatay keşif / yanal hareket (lateral movement) yapıp yapmadığını analiz eder.",
    parameters={
        "type": "object",
        "properties": {
            "ip": {"type": "string", "description": "İncelenecek IP adresi"}
        },
        "required": ["ip"]
    },
    tool_type="read",
    func=SecurityInvestigationTools.check_lateral_movement
)

# Registry for Threat Analyst (LLM 1)
ANALYST_TOOLS = {
    "inspect_ip_payloads": TOOL_INSPECT_IP_PAYLOADS,
    "query_ip_history": TOOL_QUERY_IP_HISTORY,
    "check_service_latency": TOOL_CHECK_SERVICE_LATENCY,
    "check_allowlist": TOOL_CHECK_ALLOWLIST,
    "check_beaconing": TOOL_CHECK_BEACONING,
    "check_data_volume": TOOL_CHECK_DATA_VOLUME,
    "check_lateral_movement": TOOL_CHECK_LATERAL_MOVEMENT,
    "get_window_history": TOOL_GET_WINDOW_HISTORY,
    "get_current_window": TOOL_GET_CURRENT_WINDOW
}

# Registry for Security Verifier / Critic (LLM 2)
VERIFIER_TOOLS = {
    "check_allowlist": TOOL_CHECK_ALLOWLIST,
    "check_service_latency": TOOL_CHECK_SERVICE_LATENCY,
    "check_beaconing": TOOL_CHECK_BEACONING,
    "check_data_volume": TOOL_CHECK_DATA_VOLUME,
    "check_lateral_movement": TOOL_CHECK_LATERAL_MOVEMENT,
    "inspect_ip_payloads": TOOL_INSPECT_IP_PAYLOADS,
    "query_ip_history": TOOL_QUERY_IP_HISTORY,
    "get_window_history": TOOL_GET_WINDOW_HISTORY,
    "get_current_window": TOOL_GET_CURRENT_WINDOW
}
