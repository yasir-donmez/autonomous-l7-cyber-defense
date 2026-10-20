import time
from typing import List, Tuple
from agents.config import ALLOWLIST, DEFAULT_QUARANTINE_TTL
from agents.models import IndictmentReport, ActionProposal, VerificationReport, WindowStats
from agents.verifier import VerifierAgent
from agents.state import system_state

class ResponderAgent:
    def __init__(self, quarantine_ttl: int = DEFAULT_QUARANTINE_TTL):
        self.quarantine_ttl = quarantine_ttl
        self.last_restart_times = {}
        self.verifier = VerifierAgent()

    def plan(self, indictment: IndictmentReport, current_window: WindowStats) -> Tuple[List[ActionProposal], VerificationReport]:
        proposals: List[ActionProposal] = []
        now = time.time()

        # 1. Müfettiş (LLM 2 - Safety Critic) Bağımsız Denetimi
        verification = self.verifier.audit(indictment, current_window)

        # 2. Threat Mitigation Action (Only if Verifier APPROVED)
        if indictment.is_threat and verification.verdict == "APPROVED" and verification.approved_action != "observe":
            proposal = ActionProposal(
                action_type=verification.approved_action or "block_at_gateway",
                target=verification.target or indictment.target_ip,
                ttl_seconds=verification.ttl_seconds or self.quarantine_ttl,
                reason=f"{indictment.threat_type} (Onaylandı): {verification.verifier_thought}",
                approved_by_guardrails=True,
                critic_verdict=verification.verdict
            )
            proposals.append(proposal)
        elif indictment.is_threat and verification.verdict == "VETOED":
            # Record Vetoed Proposal for UI observability
            proposal = ActionProposal(
                action_type=indictment.candidate_action,
                target=indictment.target_ip,
                ttl_seconds=0,
                reason=f"Müfettiş Tarafından Veto Edildi: {verification.verifier_thought}",
                approved_by_guardrails=False,
                critic_verdict="VETOED"
            )
            proposals.append(proposal)

        # 3. Self-Healing Actions based on Service Health
        for svc_name, is_healthy in system_state.service_health.items():
            if not is_healthy:
                # Primary payment service failover to warm standby
                if svc_name == "payment-service" and not system_state.payment_backup_active:
                    proposals.append(ActionProposal(
                        action_type="switch_to_backup",
                        target="order-service",
                        reason="payment-service arızalı; trafik yedek ödeme servisine aktarılıyor.",
                        approved_by_guardrails=True,
                        critic_verdict="APPROVED"
                    ))
                
                # Propose restarting unhealthy service with 45s cooldown
                last_restart = self.last_restart_times.get(svc_name, 0)
                if now - last_restart >= 45:
                    self.last_restart_times[svc_name] = now
                    proposals.append(ActionProposal(
                        action_type="restart_service",
                        target=svc_name,
                        reason=f"{svc_name} sağlık kontrolünden geçemedi; otomatik yeniden başlatılıyor.",
                        approved_by_guardrails=True,
                        critic_verdict="APPROVED"
                    ))

        return proposals, verification
