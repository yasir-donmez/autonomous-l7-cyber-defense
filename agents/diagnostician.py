import json
import httpx
from typing import List, Dict, Any, Optional
from agents.config import OLLAMA_BASE_URL, OLLAMA_MODEL, LLM_TIMEOUT
from agents.models import WindowStats, IndictmentReport
from agents.tools import SecurityInvestigationTools
from agents.state import system_state

ANALYST_SYSTEM_PROMPT = """You are a Senior Cyber Threat Analyst AI Agent (LLM 1).
Analyze the network traffic indicators AND forensic tool investigation findings to produce an indictment report (Scratchpad).

Categories:
- BRUTEFORCE: High authentication failure rate (401/403) targeting login endpoints from an IP.
- DOS: Single IP sending abnormally high request rate to overwhelm the server.
- DDOS: Multiple distributed IPs sending coordinated high volume traffic.
- SCANNING: Requesting multiple non-existent endpoints (high 404 error rate).
- FLASH_CROWD: High volume traffic from many unique legitimate users with normal error rate (NOT A THREAT).
- NORMAL: Standard routine user traffic (NOT A THREAT).

You MUST respond ONLY with a strict JSON object:
{
  "thought_process": "Adli Analist Düşünce Akışı: Araçlarla toplanan deliller (User-Agent, durum kodları, hedef URL'ler) neyi gösteriyor? Hata oranları ve geçmiş sabıka kaydı ne anlama geliyor? Neden bu sonuca vardın? (Türkçe 2-3 canlı cümle)",
  "threat_type": "NORMAL" | "DOS" | "DDOS" | "BRUTEFORCE" | "SCANNING" | "FLASH_CROWD",
  "is_threat": boolean,
  "confidence": float,
  "target_ip": "string",
  "candidate_action": "block_at_gateway" | "observe" | "rate_limit",
  "forensic_evidence": "Bulunan delil özeti (Örn: 14 başarısız login isteği, User-Agent: python-requests)"
}
"""

class DiagnosticianAgent:
    def __init__(self, base_url: str = OLLAMA_BASE_URL, model: str = OLLAMA_MODEL):
        self.base_url = base_url
        self.model = model

    def analyze(self, current_window: WindowStats) -> IndictmentReport:
        if current_window.total_requests == 0:
            return IndictmentReport(
                is_threat=False,
                threat_type="NORMAL",
                confidence=1.0,
                target_ip="",
                candidate_action="observe",
                forensic_evidence="Trafik tespit edilmedi",
                thought_process="Pencerede herhangi bir ağ trafiği tespit edilmedi, sistem beklemede.",
                tool_calls=[]
            )

        tot = max(current_window.total_requests, 1)
        single_ratio = current_window.max_req_per_ip / tot

        high_auth_fails = (current_window.auth_fail_rate >= 0.25 and current_window.total_requests >= 5)
        extreme_single = (current_window.req_per_sec >= 15 and single_ratio >= 0.50)
        extreme_multi = (current_window.req_per_sec >= 25 and current_window.unique_ips >= 2 and tot >= 30)
        scanning = (current_window.unique_endpoints >= 4 and current_window.error_rate >= 0.30)
        flash_crowd = (current_window.unique_ips >= 5 and current_window.error_rate <= 0.05 and current_window.req_per_sec >= 15)

        bad_auth_ips = [ip.ip for ip in current_window.top_ips if ip.auth_fail_count >= 2]
        dominant_ips = [ip.ip for ip in current_window.top_ips if ip.req_count >= 10]

        candidate_ip = bad_auth_ips[0] if bad_auth_ips else (dominant_ips[0] if dominant_ips else (current_window.top_ips[0].ip if current_window.top_ips else ""))

        # 1. TOOL CALLS: Adli delil toplama (Sadece şüpheli durumlarda çağrılır)
        tool_calls = []
        forensic_tool_data = {}
        if candidate_ip and (high_auth_fails or extreme_single or extreme_multi or scanning):
            tool1 = SecurityInvestigationTools.inspect_ip_payloads(candidate_ip, limit=5)
            tool2 = SecurityInvestigationTools.query_ip_history(candidate_ip, lookback_seconds=30)
            tool_calls.extend([tool1, tool2])
            forensic_tool_data = {
                "inspected_ip": candidate_ip,
                "payload_analysis": tool1.output,
                "behavioral_history": tool2.output
            }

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
                "auth_fail_rate": round(current_window.auth_fail_rate, 2)
            },
            "candidate_attacker_ip": candidate_ip,
            "forensic_tool_findings": forensic_tool_data
        }

        user_content = f"Traffic Window & Forensic Investigation:\n{json.dumps(indicators, ensure_ascii=False, indent=2)}"

        report_dict = self._call_ollama(user_content)
        if report_dict:
            thought = report_dict.get("thought_process", "")
            threat_type = report_dict.get("threat_type", "NORMAL")
            is_threat = report_dict.get("is_threat", False)
            evidence = report_dict.get("forensic_evidence", f"{threat_type} incelemesi tamamlandı.")
            target = report_dict.get("target_ip", candidate_ip)

            system_state.log_thought(
                "ANALİST",
                f"🔍 {thought} ➔ İddia: {threat_type} (Hedef: {target})",
                level="ALERT" if is_threat else "INFO"
            )

            return IndictmentReport(
                is_threat=is_threat,
                threat_type=threat_type,
                confidence=float(report_dict.get("confidence", 0.90)),
                target_ip=target,
                candidate_action=report_dict.get("candidate_action", "block_at_gateway" if is_threat else "observe"),
                forensic_evidence=evidence,
                thought_process=thought,
                tool_calls=tool_calls
            )

        # Fallback if Ollama timeout
        system_state.log_thought("ANALİST", "Ollama yanıt vermedi; acil durum kural motoru devrede.", level="WARN")
        return self._heuristic_fallback(current_window, candidate_ip, tool_calls)

    def _call_ollama(self, user_content: str) -> Optional[dict]:
        url = f"{self.base_url}/api/chat"
        payload = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": ANALYST_SYSTEM_PROMPT},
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
                    return json.loads(content)
        except Exception:
            return None

    def _heuristic_fallback(self, w: WindowStats, target_ip: str, tool_calls: list) -> IndictmentReport:
        if w.auth_fail_rate > 0.25 and w.total_requests >= 5:
            thought = f"inspect_ip_payloads aracıyla yapılan incelemede {target_ip} adresinden sürekli 401 yetki hatası alındığı saptandı. Parola deneme saldırısı tespit edildi."
            return IndictmentReport(
                is_threat=True,
                threat_type="BRUTEFORCE",
                confidence=0.95,
                target_ip=target_ip,
                candidate_action="block_at_gateway",
                forensic_evidence=f"{target_ip} üzerinden %{int(w.auth_fail_rate*100)} yetki hatası",
                thought_process=thought,
                tool_calls=tool_calls
            )

        if w.req_per_sec >= 15:
            thought = f"{target_ip} adresinden saniyede {w.req_per_sec:.1f} istek gönderiliyor. DoS saldırısı olarak değerlendirildi."
            return IndictmentReport(
                is_threat=True,
                threat_type="DOS",
                confidence=0.90,
                target_ip=target_ip,
                candidate_action="block_at_gateway",
                forensic_evidence=f"Aşırı istek hızı: {w.req_per_sec:.1f} req/s",
                thought_process=thought,
                tool_calls=tool_calls
            )

        thought = "Trafik parametreleri ve adli göstergeler olağan sınırlar içerisinde. Sistem kararlı."
        return IndictmentReport(
            is_threat=False,
            threat_type="NORMAL",
            confidence=1.0,
            target_ip="",
            candidate_action="observe",
            forensic_evidence="Temiz trafik akışı",
            thought_process=thought,
            tool_calls=tool_calls
        )
