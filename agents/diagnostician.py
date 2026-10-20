import json
import httpx
from typing import List, Dict, Any, Optional
from agents.config import OLLAMA_BASE_URL, OLLAMA_MODEL, LLM_TIMEOUT
from agents.models import WindowStats, DiagnosisReport
from agents.state import system_state

SYSTEM_PROMPT = """You are an autonomous Cybersecurity Diagnostician AI Agent.
Analyze the provided traffic indicators and output your thought process (scratchpad) in Turkish, followed by the threat classification.

Categories:
- BRUTEFORCE: High authentication failure rate (401/403) targeting login endpoints from an IP.
- DOS: Single IP sending abnormally high request rate to overwhelm the server.
- DDOS: Multiple distributed IPs sending coordinated high volume traffic.
- SCANNING: Requesting multiple non-existent endpoints (high 404 error rate).
- FLASH_CROWD: High volume traffic from many unique legitimate users with normal error rate (NOT A THREAT).
- NORMAL: Standard routine user traffic (NOT A THREAT).

You MUST respond ONLY with a strict JSON object:
{
  "thought_process": "Analist düşünce akışı (scratchpad): Trafikte ne gözlemlendi? Sayılar, tekil IP ve hata oranları neye işaret ediyor? Neden bu karara varıldı? (Türkçe 2-3 cümle)",
  "threat_type": "NORMAL" | "DOS" | "DDOS" | "BRUTEFORCE" | "SCANNING" | "FLASH_CROWD",
  "is_threat": boolean,
  "confidence": float,
  "attacker_ips": ["string"],
  "is_flash_crowd": boolean,
  "recommended_action": "block_at_gateway" | "observe"
}
"""

class DiagnosticianAgent:
    def __init__(self, base_url: str = OLLAMA_BASE_URL, model: str = OLLAMA_MODEL):
        self.base_url = base_url
        self.model = model

    def tool_top_sources(self) -> List[dict]:
        if not system_state.window_history:
            return []
        latest = system_state.window_history[-1]
        return [ip.model_dump() for ip in latest.top_ips]

    def tool_endpoint_distribution(self) -> Dict[str, int]:
        if not system_state.window_history:
            return {}
        return system_state.window_history[-1].endpoints

    def analyze(self, current_window: WindowStats) -> DiagnosisReport:
        if current_window.total_requests == 0:
            return DiagnosisReport(
                is_threat=False,
                threat_type="NORMAL",
                confidence=1.0,
                attacker_ips=[],
                is_flash_crowd=False,
                thought_process="Pencerede herhangi bir ağ trafiği tespit edilmedi, sistem beklemede.",
                reasoning_tr="Pencerede hiç trafik tespit edilmedi.",
                recommended_action="observe"
            )

        # Pre-calculated indicators to guide LLM reasoning
        tot = max(current_window.total_requests, 1)
        single_ratio = current_window.max_req_per_ip / tot

        high_auth_fails = (current_window.auth_fail_rate >= 0.25 and current_window.total_requests >= 5)
        extreme_single = (current_window.req_per_sec >= 15 and single_ratio >= 0.50)
        extreme_multi = (current_window.req_per_sec >= 25 and current_window.unique_ips >= 2 and tot >= 30)
        scanning = (current_window.unique_endpoints >= 4 and current_window.error_rate >= 0.30)
        flash_crowd = (current_window.unique_ips >= 5 and current_window.error_rate <= 0.05 and current_window.req_per_sec >= 15)

        # Identify bad IPs
        bad_auth_ips = [ip.ip for ip in current_window.top_ips if ip.auth_fail_count >= 2]
        dominant_ips = [ip.ip for ip in current_window.top_ips if ip.req_count >= 10]

        indicators = {
            "high_auth_failures": high_auth_fails,
            "extreme_traffic_single_source": extreme_single,
            "extreme_traffic_multiple_sources": extreme_multi,
            "endpoint_scanning": scanning,
            "flash_crowd_legitimate": flash_crowd,
            "stats": {
                "total_requests": current_window.total_requests,
                "req_per_sec": round(current_window.req_per_sec, 1),
                "unique_ips": current_window.unique_ips,
                "error_rate": round(current_window.error_rate, 2),
                "auth_fail_rate": round(current_window.auth_fail_rate, 2),
                "unique_endpoints": current_window.unique_endpoints
            },
            "candidate_attacker_ips": bad_auth_ips if high_auth_fails else (dominant_ips[:2] if (extreme_single or extreme_multi) else [])
        }

        user_content = f"Traffic Window Indicators:\n{json.dumps(indicators, ensure_ascii=False, indent=2)}"

        report = self._call_ollama(user_content)
        if report:
            if not report.thought_process or len(report.thought_process.strip()) < 5:
                report.thought_process = report.reasoning_tr or f"{report.threat_type} analizi tamamlandı."
            
            system_state.log_thought(
                "TEŞHİS",
                f"💭 {report.thought_process} ➔ Sonuç: {report.threat_type} (%{int(report.confidence*100)})",
                level="ALERT" if report.is_threat else "INFO"
            )
            return report

        # Fallback if Ollama timeout/error
        system_state.log_thought("TEŞHİS", "Ollama yanıt vermedi; acil durum kural motoru devreye girdi.", level="WARN")
        return self._heuristic_fallback(current_window)

    def _call_ollama(self, user_content: str) -> Optional[DiagnosisReport]:
        url = f"{self.base_url}/api/chat"
        payload = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": user_content}
            ],
            "stream": False,
            "format": "json",
            "options": {"temperature": 0.1}
        }

        try:
            with httpx.Client(timeout=LLM_TIMEOUT) as client:
                resp = client.post(url, json=payload)
                if resp.status_code == 200:
                    data = resp.json()
                    content = data.get("message", {}).get("content", "").strip()
                    parsed = json.loads(content)
                    
                    # Ensure thought_process is saved to reasoning_tr if missing
                    if "thought_process" in parsed and not parsed.get("reasoning_tr"):
                        parsed["reasoning_tr"] = parsed["thought_process"]
                    elif "reasoning_tr" in parsed and not parsed.get("thought_process"):
                        parsed["thought_process"] = parsed["reasoning_tr"]

                    return DiagnosisReport(**parsed)
        except Exception:
            return None

    def _heuristic_fallback(self, w: WindowStats) -> DiagnosisReport:
        top_ips = [ip.ip for ip in w.top_ips]

        if w.auth_fail_rate > 0.25 and w.total_requests >= 5:
            bad_ips = [ip.ip for ip in w.top_ips if ip.auth_fail_count >= 2]
            target_ip = bad_ips[0] if bad_ips else (top_ips[0] if top_ips else "172.18.0.8")
            thought = f"{target_ip} IP adresinden arka arkaya başarısız parola denemeleri tespit edildi (%{int(w.auth_fail_rate*100)} yetki hatası). Bu durum açık bir parola tahmin saldırısıdır."
            return DiagnosisReport(
                is_threat=True,
                threat_type="BRUTEFORCE",
                confidence=0.95,
                attacker_ips=[target_ip],
                thought_process=thought,
                reasoning_tr=thought,
                recommended_action="block_at_gateway"
            )

        if w.req_per_sec >= 15:
            dominant_ip = top_ips[0] if top_ips else "172.18.0.8"
            thought = f"{dominant_ip} adresinden gelen saniyede {w.req_per_sec:.1f} istek sunucu kapasitesini zorluyor. Tekil kaynaklı DoS saldırısı olarak değerlendirildi."
            return DiagnosisReport(
                is_threat=True,
                threat_type="DOS",
                confidence=0.90,
                attacker_ips=[dominant_ip],
                thought_process=thought,
                reasoning_tr=thought,
                recommended_action="block_at_gateway"
            )

        if w.unique_endpoints >= 4 and w.error_rate >= 0.30:
            scanner_ip = top_ips[0] if top_ips else "172.18.0.8"
            thought = f"{scanner_ip} adresinden mevcut olmayan uç noktalara ({w.unique_endpoints} farklı URL) yönelik dizin taraması (404) yapılıyor."
            return DiagnosisReport(
                is_threat=True,
                threat_type="SCANNING",
                confidence=0.88,
                attacker_ips=[scanner_ip],
                thought_process=thought,
                reasoning_tr=thought,
                recommended_action="block_at_gateway"
            )

        thought = "Trafik parametreleri olağan sınırlar içerisinde. Sistem kararlı ve meşru kullanıcılar hizmet alıyor."
        return DiagnosisReport(
            is_threat=False,
            threat_type="NORMAL",
            confidence=1.0,
            attacker_ips=[],
            thought_process=thought,
            reasoning_tr=thought,
            recommended_action="observe"
        )
