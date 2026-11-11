import time
from typing import List, Tuple, Optional
from agents.config import ALLOWLIST, DEFAULT_QUARANTINE_TTL
from agents.models import IndictmentReport, ActionProposal, VerificationReport, WindowStats
from agents.verifier import VerifierAgent
from agents.state import system_state


class ResponderAgent:
    """
    Müdahale Koordinatörü (Responder Agent):

    Mimari & Görev:
      - Güvenlik Denetçisi'nin hükmüne göre somut eylem teklifleri (ActionProposal) üretir.
      - Mikroservislerin sağlık durumunu izler ve arıza anında self-healing (yeniden başlatma,
        yedek ödeme servisine devretme) teklifleri oluşturur.
    """
    def __init__(self, quarantine_ttl: int = DEFAULT_QUARANTINE_TTL):
        self.quarantine_ttl = quarantine_ttl
        self.last_restart_times = {}
        self.verifier = VerifierAgent()

    def plan(
        self,
        indictment: IndictmentReport,
        current_window: Optional[WindowStats] = None,
        traffic_summary: Optional[dict] = None
    ) -> Tuple[List[ActionProposal], VerificationReport]:
        """
        Denetçi hükmüne göre eylem planlamasını yürütür.
        """
        proposals: List[ActionProposal] = []
        now = time.time()

        # 1. Güvenlik Denetçisi (Guardrail & Güven Kapısı) Denetimi
        verification = self.verifier.audit(indictment, current_window, traffic_summary)

        # 2. Hüküm Değerlendirmesi
        action_target = verification.target or indictment.target_ip
        chosen_action = verification.approved_action or "block_at_gateway"

        if indictment.is_threat and verification.verdict == "APPROVED" and chosen_action != "observe":
            # Kırmızı çizgi koruması: allowlist asla engellenemez
            if chosen_action in ["block_at_gateway", "rate_limit", "isolate"] and action_target in ALLOWLIST:
                proposal = ActionProposal(
                    action_type=chosen_action,
                    target=action_target,
                    ttl_seconds=0,
                    reason=f"Kırmızı Çizgi Reddi: '{action_target}' korumalı altyapı bileşenidir, {chosen_action} uygulanamaz.",
                    approved_by_guardrails=False,
                    critic_verdict="VETOED"
                )
            else:
                proposal = ActionProposal(
                    action_type=chosen_action,
                    target=action_target,
                    ttl_seconds=verification.ttl_seconds or self.quarantine_ttl,
                    reason=f"{indictment.threat_type} (Onaylandı): {verification.verifier_thought}",
                    approved_by_guardrails=True,
                    critic_verdict=verification.verdict
                )
            proposals.append(proposal)

        elif indictment.is_threat and verification.verdict == "VETOED":
            proposal = ActionProposal(
                action_type="observe",
                target=action_target or "network",
                ttl_seconds=0,
                reason=f"Denetçi Tarafından Veto Edildi: {verification.verifier_thought}",
                approved_by_guardrails=False,
                critic_verdict="VETOED"
            )
            proposals.append(proposal)

        elif verification.verdict == "ERROR" or indictment.threat_type == "ERROR":
            err_reason = (
                getattr(verification, "error", "")
                or getattr(indictment, "error", "")
                or verification.verifier_thought
                or "Analiz/denetim aşamasında hata oluştu; güvenli gözlem modunda kalındı."
            )
            proposal = ActionProposal(
                action_type="observe",
                target=action_target or "network",
                ttl_seconds=0,
                reason=f"Güvenlik Hatası (Gözlem Modu): {err_reason}",
                approved_by_guardrails=False,
                critic_verdict="ERROR"
            )
            proposals.append(proposal)

        else:
            proposal = ActionProposal(
                action_type="observe",
                target="network",
                ttl_seconds=0,
                reason="Rutin temiz trafik akışı doğrulandı; aktif ağ müdahalesine gerek duyulmadı.",
                approved_by_guardrails=True,
                critic_verdict="APPROVED"
            )
            proposals.append(proposal)

        # 3. Servis Sağlığına Dayalı Otonom İyileştirme (Self-Healing)
        for svc_name, is_healthy in system_state.service_health.items():
            if not is_healthy:
                # payment-service çöktüğünde sıcak yedeğe geçiş
                if svc_name == "payment-service" and not system_state.payment_backup_active:
                    proposals.append(ActionProposal(
                        action_type="switch_to_backup",
                        target="order-service",
                        reason="payment-service arızalı; trafik yedek ödeme servisine aktarılıyor.",
                        approved_by_guardrails=True,
                        critic_verdict="APPROVED"
                    ))

                # Arızalı servisi 45s bekleme süresiyle yeniden başlatma teklifi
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
