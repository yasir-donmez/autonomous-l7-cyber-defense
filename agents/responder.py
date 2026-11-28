from typing import List, Tuple, Optional

from agents.config import ALLOWLIST, DEFAULT_QUARANTINE_TTL
from agents.models import IndictmentReport, ActionProposal, VerificationReport, WindowStats
from agents.verifier import VerifierAgent


class ResponderAgent:
    """
    Müdahale Koordinatörü (Responder Agent):
      - Güvenlik Denetçisi'nin hükmüne göre tekil veya çoklu tehdit eylem teklifleri (ActionProposal) üretir.
    """

    def __init__(self, quarantine_ttl: int = DEFAULT_QUARANTINE_TTL):
        self.quarantine_ttl = quarantine_ttl
        self.verifier = VerifierAgent()

    def _build_proposal_for_indictment(
        self,
        indictment: IndictmentReport,
        verification: VerificationReport,
    ) -> ActionProposal:
        action_target = verification.target or indictment.target_ip
        chosen_action = verification.approved_action or "observe"

        if indictment.is_threat and verification.verdict in {"APPROVED", "DOWNGRADED"} and chosen_action != "observe":
            if chosen_action in {"block_at_gateway", "rate_limit"} and action_target in ALLOWLIST:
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
