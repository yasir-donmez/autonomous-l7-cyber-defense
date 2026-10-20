import time
from typing import List
from agents.config import ALLOWLIST, DEFAULT_QUARANTINE_TTL
from agents.models import DiagnosisReport, ActionProposal
from agents.state import system_state

class ResponderAgent:
    def __init__(self, quarantine_ttl: int = DEFAULT_QUARANTINE_TTL):
        self.quarantine_ttl = quarantine_ttl
        self.last_restart_times = {}

    def plan(self, report: DiagnosisReport) -> List[ActionProposal]:
        proposals: List[ActionProposal] = []
        now = time.time()

        # 1. Threat Mitigation Actions
        if report.is_threat and not report.is_flash_crowd:
            action_type = report.recommended_action
            if action_type not in ["block_at_gateway", "isolate", "rate_limit"]:
                action_type = "block_at_gateway"

            for ip in report.attacker_ips:
                proposal = ActionProposal(
                    action_type=action_type,
                    target=ip,
                    ttl_seconds=self.quarantine_ttl,
                    reason=f"{report.threat_type} tespiti: {report.reasoning_tr}"
                )
                self._apply_guardrails(proposal)
                proposals.append(proposal)

        # 2. Self-Healing Actions based on Service Health
        for svc_name, is_healthy in system_state.service_health.items():
            if not is_healthy:
                # If primary payment service is failing, switch traffic to standby backup
                if svc_name == "payment-service" and not system_state.payment_backup_active:
                    proposals.append(ActionProposal(
                        action_type="switch_to_backup",
                        target="order-service",
                        reason="payment-service sağlıksız; trafik yedek servise aktarılıyor.",
                        approved_by_guardrails=True
                    ))
                
                # Propose restarting the unhealthy service WITH A 45-SECOND COOLDOWN
                last_restart = self.last_restart_times.get(svc_name, 0)
                if now - last_restart >= 45:
                    self.last_restart_times[svc_name] = now
                    proposals.append(ActionProposal(
                        action_type="restart_service",
                        target=svc_name,
                        reason=f"{svc_name} sağlık kontrolünden geçemedi; otomatik yeniden başlatılıyor.",
                        approved_by_guardrails=True
                    ))

        # Log plan summary
        if proposals:
            for p in proposals:
                status_txt = "ONAYLANDI" if p.approved_by_guardrails else "REDDEDİLDİ (Guardrail Allowlist)"
                level = "WARN" if p.approved_by_guardrails else "ALERT"
                system_state.log_thought(
                    "RESPONDER",
                    f"Eylem Planı [{status_txt}]: {p.action_type} -> Hedef: {p.target} (Süre: {p.ttl_seconds}s) | Neden: {p.reason}",
                    level=level
                )
        else:
            system_state.log_thought("RESPONDER", "Herhangi bir müdahale eylemine gerek duyulmadı (Durum Güvenli).")

        return proposals

    def _apply_guardrails(self, proposal: ActionProposal):
        if proposal.target in ALLOWLIST:
            proposal.approved_by_guardrails = False
            system_state.log_thought(
                "RESPONDER",
                f"GÜVENLİK SINIRI İHLALİ ENGELLENDİ: '{proposal.target}' kritik allowlist içinde yer alıyor!",
                level="ALERT"
            )
            return

        if not proposal.target or len(proposal.target.strip()) == 0:
            proposal.approved_by_guardrails = False
            return

        proposal.approved_by_guardrails = True
