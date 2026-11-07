import time
from typing import List, Tuple, Optional, Any
from agents.config import ALLOWLIST, DEFAULT_QUARANTINE_TTL, MAX_REVISION_TURNS
from agents.models import IndictmentReport, ActionProposal, VerificationReport, WindowStats
from agents.verifier import VerifierAgent
from agents.state import system_state

class ResponderAgent:
    """
    Müzakere ve Yanıt Koordinatörü (Responder Agent):

    Mimari & Görev:
      - Analist (LLM 1) ve Müfettiş (LLM 2) arasındaki denetim ve müzakere sürecini koordine eder.
      - Müfettiş teklifi veto ederse (ve kırmızı çizgi ihlali değilse), Analist'e Tur 2 revizyon fırsatı tanır.
      - Nihai doğrulanmış hükme göre somut ActionProposal nesneleri üretir.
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
        traffic_summary: Optional[dict] = None,
        diagnostician: Optional[Any] = None
    ) -> Tuple[List[ActionProposal], VerificationReport]:
        """
        Analist ve Müfettiş arasındaki uzlaşma ve yanıt planlamasını yürütür.

        Süreç:
          1. Müfettiş (LLM 2) bağımsız denetimi (Tur 1).
          2. VETO durumu: Kırmızı çizgi değilse Analist'e revizyon yaptırılır (Tur 2).
          3. Nihai Hüküm Değerlendirmesi:
             - APPROVED: Onaylanan eylem için ActionProposal oluşturulur (karantina/izolasyon).
             - VETOED: Teklif reddedilir; güvenli 'observe' moduna geçilir.
             - ERROR: Analiz/denetim hatasında açıkça critic_verdict='ERROR' ile güvenli 'observe' uygulanır.
             - NORMAL: Olağan temiz trafik için 'observe' teklifi üretilir.
          4. Self-Healing: Mikroservis arızalarında otomatik restart veya backup failover teklifleri eklenir.
        """
        proposals: List[ActionProposal] = []
        now = time.time()

        # 1. Müfettiş (LLM 2 - Safety Critic) Bağımsız Denetimi (Tur 1)
        verification = self.verifier.audit(indictment, current_window, traffic_summary)
        active_indictment = indictment
        turn_count = 1

        # 2. VETO -> Analist Geri Dönüşü (Tur 2 - Revizyon)
        # Kırmızı çizgi reddi değilse ve diagnostician nesnesi mevcutsa Analist'e yeniden değerlendirme fırsatı verilir
        if (
            indictment.is_threat
            and verification.verdict == "VETOED"
            and not verification.is_red_line_rejection
            and diagnostician is not None
            and MAX_REVISION_TURNS >= 2
        ):
            system_state.log_thought(
                "MÜZAKERE",
                f"Müfettiş teklifi veto etti ('{verification.veto_reason}'). Analist ile Tur 2 revizyon müzakeresi başlatılıyor.",
                level="WARN"
            )
            # Analist vetoyu değerlendirir
            revised_indictment = diagnostician.analyze_revision(
                indictment,
                verification.veto_reason or verification.verifier_thought,
                traffic_summary
            )
            active_indictment = revised_indictment
            turn_count = 2

            # Müfettiş revize teklifi tekrar denetler
            revised_verification = self.verifier.audit(revised_indictment, current_window, traffic_summary)
            verification = revised_verification

        # 3. Nihai Hüküm Değerlendirmesi
        action_target = verification.target or active_indictment.target_ip
        chosen_action = verification.approved_action or "block_at_gateway"

        if active_indictment.is_threat and verification.verdict == "APPROVED" and chosen_action != "observe":
            # Kırmızı çizgi koruması: allowlist veya korumalı hedef asla uygulanamaz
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
                revision_tag = " (Revizyon Onaylandı)" if turn_count > 1 else " (Onaylandı)"
                proposal = ActionProposal(
                    action_type=chosen_action,
                    target=action_target,
                    ttl_seconds=verification.ttl_seconds or self.quarantine_ttl,
                    reason=f"{active_indictment.threat_type}{revision_tag}: {verification.verifier_thought}",
                    approved_by_guardrails=True,
                    critic_verdict=verification.verdict
                )
            proposals.append(proposal)

        elif active_indictment.is_threat and verification.verdict == "VETOED":
            # 2 tur sonunda anlaşma sağlanamadı veya veto edildi: güvenli sonuç observe
            reason_msg = (
                f"Müfettiş Tarafından Veto Edildi (2 tur sonunda uzlaşılamadı): {verification.verifier_thought}"
                if turn_count > 1
                else f"Müfettiş Tarafından Veto Edildi: {verification.verifier_thought}"
            )
            proposal = ActionProposal(
                action_type="observe",
                target=action_target or "network",
                ttl_seconds=0,
                reason=reason_msg,
                approved_by_guardrails=False,
                critic_verdict="VETOED"
            )
            proposals.append(proposal)

        elif verification.verdict == "ERROR" or active_indictment.threat_type == "ERROR":
            # Analist veya Müfettiş aşamasında hata: sessiz onay yerine açık ERROR teklifi üret
            err_reason = (
                getattr(verification, "error", "")
                or getattr(active_indictment, "error", "")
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
            # Normal durumda 'işlem gerekmiyor / observe' teklifi
            proposal = ActionProposal(
                action_type="observe",
                target="network",
                ttl_seconds=0,
                reason="Rutin temiz trafik akışı doğrulandı; aktif ağ müdahalesine gerek duyulmadı.",
                approved_by_guardrails=True,
                critic_verdict="APPROVED"
            )
            proposals.append(proposal)

        # 4. Self-Healing Actions based on Service Health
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
