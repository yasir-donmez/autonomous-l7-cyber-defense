import time
from typing import List, Tuple, Optional

from agents.config import ALLOWLIST, DEFAULT_QUARANTINE_TTL
from agents.models import IndictmentReport, ActionProposal, VerificationReport, WindowStats
from agents.verifier import VerifierAgent
from agents.state import system_state


class ResponderAgent:
    """
    Müdahale Koordinatörü (Responder Agent):
      - Güvenlik Denetçisi'nin hükmüne göre tekil veya çoklu tehdit eylem teklifleri (ActionProposal) üretir.
      - Mikroservislerin sağlık durumunu izleyerek arıza anında self-healing (restart_service) önerir.
    """

    def __init__(self, quarantine_ttl: int = DEFAULT_QUARANTINE_TTL):
        self.quarantine_ttl = quarantine_ttl
        self.last_restart_times: dict[str, float] = {}
        self.verifier = VerifierAgent()

    def _build_proposal_for_indictment(
        self,
        indictment: IndictmentReport,
        verification: VerificationReport,
    ) -> ActionProposal:
        action_target = verification.target or indictment.target_ip
        chosen_action = verification.approved_action or "observe"

        if indictment.is_threat and verification.verdict in {"APPROVED", "DOWNGRADED"} and chosen_action != "observe":
            if chosen_action in {"block_at_gateway", "rate_limit", "isolate"} and action_target in ALLOWLIST:
                return ActionProposal(
                    action_type=chosen_action,
                    target=action_target,
                    ttl_seconds=0,
                    reason=f"Kırmızı Çizgi Reddi: '{action_target}' korumalı altyapı bileşenidir, {chosen_action} uygulanamaz.",
                    approved_by_guardrails=False,
                    verifier_verdict="VETOED",
                )
            return ActionProposal(
                action_type=chosen_action,
                target=action_target,
                ttl_seconds=verification.ttl_seconds or self.quarantine_ttl,
                reason=f"{indictment.threat_type} ({verification.verdict}): {verification.verifier_thought}",
                approved_by_guardrails=True,
                verifier_verdict=verification.verdict,
            )

        if indictment.is_threat and verification.verdict == "VETOED":
            return ActionProposal(
                action_type="observe",
                target=action_target or "network",
                ttl_seconds=0,
                reason=f"Denetçi Tarafından Veto Edildi: {verification.verifier_thought}",
                approved_by_guardrails=False,
                verifier_verdict="VETOED",
            )

        if verification.verdict == "ERROR" or indictment.threat_type == "ERROR":
            err_reason = verification.error or indictment.error or verification.verifier_thought
            return ActionProposal(
                action_type="observe",
                target=action_target or "network",
                ttl_seconds=0,
                reason=f"Güvenlik Hatası (Gözlem Modu): {err_reason}",
                approved_by_guardrails=False,
                verifier_verdict="ERROR",
            )

        return ActionProposal(
            action_type="observe",
            target=action_target or "network",
            ttl_seconds=0,
            reason="Rutin temiz trafik akışı doğrulandı; aktif ağ müdahalesine gerek duyulmadı.",
            approved_by_guardrails=True,
            verifier_verdict=verification.verdict,
        )

    def _collect_self_healing_proposals(self) -> List[ActionProposal]:
        proposals: List[ActionProposal] = []
        now = time.time()
        for svc_name, is_healthy in system_state.service_health.items():
            if not is_healthy:
                last_restart = self.last_restart_times.get(svc_name, 0.0)
                if now - last_restart >= 45:
                    self.last_restart_times[svc_name] = now
                    proposals.append(ActionProposal(
                        action_type="restart_service",
                        target=svc_name,
                        reason=f"{svc_name} sağlık kontrolünden geçemedi; otomatik yeniden başlatılıyor.",
                        approved_by_guardrails=True,
                        verifier_verdict="APPROVED",
                    ))
        return proposals

    def plan_batch(
        self,
        indictments: List[IndictmentReport],
        current_window: Optional[WindowStats] = None,
        traffic_summary: Optional[dict] = None,
    ) -> Tuple[List[ActionProposal], List[VerificationReport]]:
        """Penceredeki tüm teşhis raporları için denetim ve eylem planlaması yürütür."""
        proposals: List[ActionProposal] = []
        verifications: List[VerificationReport] = []

        for ind in indictments:
            ver = self.verifier.audit(ind, current_window, traffic_summary)
            verifications.append(ver)
            proposals.append(self._build_proposal_for_indictment(ind, ver))

        proposals.extend(self._collect_self_healing_proposals())
        return proposals, verifications

    def plan(
        self,
        indictment: IndictmentReport,
        current_window: Optional[WindowStats] = None,
        traffic_summary: Optional[dict] = None,
    ) -> Tuple[List[ActionProposal], VerificationReport]:
        """Tek bir teşhis raporu için denetim ve eylem planlaması yürütür."""
        proposals, verifications = self.plan_batch([indictment], current_window, traffic_summary)
        return proposals, verifications[0]
