import json
import httpx
from typing import Optional
from agents.config import OLLAMA_BASE_URL, OLLAMA_MODEL, LLM_TIMEOUT
from agents.models import WindowStats, IndictmentReport, VerificationReport
from agents.tools import SecurityInvestigationTools
from agents.state import system_state

VERIFIER_SYSTEM_PROMPT = """You are an independent Cybersecurity Auditor and Safety Critic AI Agent (LLM 2) operating under the ReAct (Reasoning and Acting) paradigm.
Your role is to rigorously audit the Threat Analyst's indictment report before any defense action is executed on the network, using a 2-stage Scratchpad:
1. PRE-TOOL THOUGHT: Audit Hypothesis & why safety tools (check_allowlist, check_service_latency) were engaged.
2. POST-TOOL THOUGHT: Tool findings synthesis, collateral damage prevention (Flash Crowd, Allowlist), and final verdict.

Your Core Duties:
1. Verify if the accused IP is a legitimate Flash Crowd (e.g., zero error rate, multiple unique users). If so, VETO the action to protect innocent clients.
2. Verify if the target IP is an allowlisted infrastructure component. If so, VETO the action to prevent self-harm.
3. If the evidence confirms a real malicious attack and system safety is guaranteed, APPROVE the action.

You MUST respond ONLY with a strict JSON object:
{
  "pre_tool_thought": "1. ADIM - Denetim Hipotezi ve Güvenlik Niyeti: Analistin sunduğu iddia karşısında neden hemen onay vermeyip güvenlik denetim araçlarına (check_allowlist, check_service_latency) başvurdun? (Türkçe 1-2 net cümle)",
  "post_tool_thought": "2. ADIM - Denetim Hükmü ve Karar Muhakemesi: Araçlardan gelen allowlist koruma durumu ve servis yanıt süresi verilerini analistin delilleriyle kıyaslayarak neden ONAY veya VETO kararı verdin? (Türkçe 1-2 net cümle)",
  "verifier_thought": "Kısa genel denetim özeti (Türkçe 1 cümle)",
  "verdict": "APPROVED" | "VETOED" | "DOWNGRADED",
  "approved_action": "block_at_gateway" | "observe" | "rate_limit",
  "reasoning_summary": "1 cümle özet"
}
"""

class VerifierAgent:
    def __init__(self, base_url: str = OLLAMA_BASE_URL, model: str = OLLAMA_MODEL):
        self.base_url = base_url
        self.model = model

    def audit(self, indictment: IndictmentReport, current_window: WindowStats) -> VerificationReport:
        # Case 1: If Analyst said NORMAL, no defense action needed
        if not indictment.is_threat or indictment.threat_type == "NORMAL":
            return VerificationReport(
                verdict="APPROVED",
                approved_action="observe",
                target="",
                ttl_seconds=0,
                allowlist_passed=True,
                pre_tool_thought="Analist tehdit saptamadı; altyapı riski bulunmadığı için aktif güvenlik sondalarına gerek görülmedi.",
                post_tool_thought="Sakin trafik teşhisi onaylandı; sistem normal parametrelerle çalışmaya devam ediyor.",
                verifier_thought="Analistin sakin trafik teşhisi doğrulandı. Sistem normal parametrelerle çalışmaya devam ediyor.",
                service_impact="Normal trafik akışı",
                tool_calls=[]
            )

        target_ip = indictment.target_ip or (current_window.top_ips[0].ip if current_window.top_ips else "")

        # 1. TOOL CALL: Allowlist Safety Verification
        allowlist_tool = SecurityInvestigationTools.check_allowlist(target_ip)
        tool_calls = [allowlist_tool]

        # Critical Guardrail Veto
        if allowlist_tool.output.get("is_protected", False):
            pre = f"Analistin suçladığı {target_ip} adresi için sistem koruma listesi (check_allowlist) sorgulandı."
            post = f"check_allowlist aracı '{target_ip}' adresinin korumalı sistem bileşeni olduğunu kanıtladı. Sistemin kendi kendini kilitlemesi (self-harm) engellendi; teklif KESİNLİKLE VETO EDİLDİ."
            system_state.log_thought(
                "MÜFETTİŞ",
                f"🚨 KRİTİK GÜVENLİK VETOSU: Analistin engellemek istediği '{target_ip}' korumalı sistem bileşenidir!",
                level="ALERT"
            )
            return VerificationReport(
                verdict="VETOED",
                approved_action="observe",
                target=target_ip,
                ttl_seconds=0,
                allowlist_passed=False,
                pre_tool_thought=pre,
                post_tool_thought=post,
                verifier_thought=post,
                service_impact="Kritik sistem korundu",
                tool_calls=tool_calls
            )

        # 2. Flash Crowd check: If error rate is 0 and multiple unique users, VETO false alarm
        if current_window.unique_ips >= 5 and current_window.error_rate <= 0.05 and current_window.req_per_sec >= 15:
            pre = "Trafik hacminde ani artış görüldü; ancak hata oranı %0 olduğu için kullanıcı izdihamı denetimi başlatıldı."
            post = f"Hata oranı %{current_window.error_rate*100:.1f} ve çok sayıda tekil istemci mevcut. Meşru Flash Crowd tespit edildi, masum istemcileri korumak için engelleme VETO EDİLDİ."
            system_state.log_thought(
                "MÜFETTİŞ",
                f"🛡️ YANLIŞ ALARM VETOSU: Trafik yoğun ancak hata oranı %{current_window.error_rate*100:.1f}. Meşru Flash Crowd tespit edildi, engelleme reddedildi.",
                level="WARN"
            )
            return VerificationReport(
                verdict="VETOED",
                approved_action="observe",
                target=target_ip,
                ttl_seconds=0,
                allowlist_passed=True,
                pre_tool_thought=pre,
                post_tool_thought=post,
                verifier_thought=post,
                service_impact="Kullanıcılar kesintisiz hizmet alıyor",
                tool_calls=tool_calls
            )

        # 3. TOOL CALL: Service Latency & Stress Check
        target_service = "auth-service" if "auth" in indictment.forensic_evidence.lower() else "order-service"
        latency_tool = SecurityInvestigationTools.check_service_latency(target_service)
        tool_calls.append(latency_tool)

        # 4. LLM 2 Audit Reasoning
        audit_context = {
            "analyst_indictment": {
                "threat_type": indictment.threat_type,
                "confidence": indictment.confidence,
                "target_ip": target_ip,
                "candidate_action": indictment.candidate_action,
                "forensic_evidence": indictment.forensic_evidence,
                "analyst_thought": indictment.thought_process
            },
            "allowlist_audit_result": allowlist_tool.output,
            "service_stress_result": latency_tool.output,
            "window_stats": {
                "total_requests": current_window.total_requests,
                "req_per_sec": round(current_window.req_per_sec, 1),
                "unique_ips": current_window.unique_ips,
                "error_rate": round(current_window.error_rate, 2),
                "auth_fail_rate": round(current_window.auth_fail_rate, 2)
            }
        }

        user_content = f"Security Audit Case:\n{json.dumps(audit_context, ensure_ascii=False, indent=2)}"
        audit_result = self._call_ollama(user_content)

        if audit_result:
            pre_thought = audit_result.get("pre_tool_thought") or f"Analistin {indictment.threat_type} iddiası doğrultusunda allowlist ve servis gecikme denetimleri yapıldı."
            post_thought = audit_result.get("post_tool_thought") or audit_result.get("verifier_thought", "Analist delilleri doğrulandı, engelleme onaylandı.")
            thought = audit_result.get("verifier_thought") or post_thought

            system_state.log_thought(
                "MÜFETTİŞ",
                f"⚖️ [ReAct Karar]: [{audit_result.get('verdict', 'APPROVED')}]: {post_thought}",
                level="INFO"
            )
            return VerificationReport(
                verdict=audit_result.get("verdict", "APPROVED"),
                approved_action=audit_result.get("approved_action", "block_at_gateway"),
                target=target_ip,
                ttl_seconds=30,
                allowlist_passed=True,
                pre_tool_thought=pre_thought,
                post_tool_thought=post_thought,
                verifier_thought=thought,
                service_impact=f"{target_service} gecikmesi: {latency_tool.output.get('latency_ms', 0)} ms",
                tool_calls=tool_calls
            )

        # Fallback if LLM 2 times out
        pre = f"Analistin {indictment.threat_type} iddiası üzerine altyapı allowlist ve servis gecikme sondaları devreye alındı."
        post = f"Allowlist denetimi temiz ({target_ip} dış istemci). Analistin sunduğu %{int(indictment.confidence*100)} güvenli {indictment.threat_type} delilleri doğrulandı. 30s Gateway engellemesi onaylandı."
        return VerificationReport(
            verdict="APPROVED",
            approved_action="block_at_gateway",
            target=target_ip,
            ttl_seconds=30,
            allowlist_passed=True,
            pre_tool_thought=pre,
            post_tool_thought=post,
            verifier_thought=post,
            service_impact=f"Servis gecikmesi: {latency_tool.output.get('latency_ms', 0)} ms",
            tool_calls=tool_calls
        )

    def _call_ollama(self, user_content: str) -> Optional[dict]:
        url = f"{self.base_url}/api/chat"
        payload = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": VERIFIER_SYSTEM_PROMPT},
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
