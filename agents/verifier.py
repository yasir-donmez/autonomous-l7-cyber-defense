from typing import Optional

from agents.config import (
    ALLOWLIST,
    CONFIDENCE_LOW_THRESHOLD,
    CONFIDENCE_HIGH_THRESHOLD,
    DEFAULT_QUARANTINE_TTL,
)
from agents.models import WindowStats, IndictmentReport, VerificationReport
from agents.security import check_allowlist
from agents.state import system_state


class VerifierAgent:
    """
    Bağımsız Siber Güvenlik Denetçisi ve Guardrail Müfettişi (Verifier):
      1. Kırmızı Çizgi Koruması: ALLOWLIST içindeki kritik altyapı bileşenleri asla
         engellenemez veya izole edilemez (VETOED).
      2. Nöral Güven Kapısı:
         * conf >= CONFIDENCE_HIGH_THRESHOLD (0.82): APPROVED (tam eylem)
         * CONFIDENCE_LOW_THRESHOLD <= conf < CONFIDENCE_HIGH_THRESHOLD: DOWNGRADED (rate_limit)
         * conf < CONFIDENCE_LOW_THRESHOLD (0.65): DOWNGRADED (observe)
    """

    def __init__(self, *args, **kwargs):
        pass

    def audit(
        self,
        indictment: IndictmentReport,
        current_window: Optional[WindowStats] = None,
        traffic_summary: Optional[dict] = None,
    ) -> VerificationReport:
        if indictment.threat_type == "ERROR":
            err_text = indictment.error or "Analiz hatası: Geçersiz teşhis."
            return VerificationReport(
                verdict="ERROR",
                approved_action="observe",
                target="",
                ttl_seconds=0,
                allowlist_passed=True,
                verifier_thought=err_text,
                service_impact="Eylem uygulanmadı (Hata durumu)",
                veto_reason=err_text,
                error=err_text,
            )

        if not indictment.is_threat or indictment.threat_type in {"NORMAL", "FLASH_CROWD"}:
            conf = float(indictment.confidence)
            tier = "HIGH" if conf >= CONFIDENCE_HIGH_THRESHOLD else ("MEDIUM" if conf >= CONFIDENCE_LOW_THRESHOLD else "LOW")
            return VerificationReport(
                verdict="APPROVED",
                approved_action="observe",
                target="",
                ttl_seconds=0,
                allowlist_passed=True,
                verifier_thought="Meşru trafik / kampanya izdihamı teşhisi doğrulandı. Sistem gözlem modunda.",
                service_impact="Normal trafik akışı",
                guardrail_checks={
                    "allowlist": {"status": "PASS", "is_protected": False, "passed": True},
                    "confidence_gate": {
                        "status": "PASS",
                        "confidence": conf,
                        "threshold_min": CONFIDENCE_LOW_THRESHOLD,
                        "threshold_high": CONFIDENCE_HIGH_THRESHOLD,
                        "tier": tier,
                        "verdict": "APPROVED",
                        "action": "observe",
                    },
                },
                veto_reason="",
            )

        target_ip = indictment.target_ip
        if not target_ip and current_window and current_window.top_ips:
            target_ip = current_window.top_ips[0].ip

        allowlist_res = check_allowlist(target_ip)
        is_protected = allowlist_res.get("is_protected", False)
        can_safely_block = allowlist_res.get("can_safely_block", not is_protected)

        if is_protected or not can_safely_block or target_ip in ALLOWLIST:
            red_line_msg = (
                f"KIRMIZI ÇİZGİ ENGELİ: '{target_ip}' korumalı sistem altyapı bileşenidir "
                "(can_safely_block=False). Asla engellenemez!"
            )
            system_state.add_red_line_rejection(target_ip, indictment.candidate_action, red_line_msg)
            return VerificationReport(
                verdict="VETOED",
                approved_action="observe",
                target=target_ip,
                ttl_seconds=0,
                allowlist_passed=False,
                verifier_thought=(
                    f"check_allowlist '{target_ip}' adresinin korumalı sistem bileşeni olduğunu doğruladı; "
                    "teklif KESİNLİKLE VETO EDİLDİ."
                ),
                service_impact="Kritik sistem korundu",
                guardrail_checks={
                    "allowlist": {
                        "target": target_ip,
                        "is_protected": is_protected,
                        "can_safely_block": can_safely_block,
                        "passed": False,
                    },
                    "confidence_gate": {
                        "confidence": float(indictment.confidence),
                        "threshold_min": CONFIDENCE_LOW_THRESHOLD,
                        "threshold_high": CONFIDENCE_HIGH_THRESHOLD,
                        "tier": "VETOED",
                        "verdict": "VETOED",
                        "action": "observe",
                    },
                    "status": "RED_LINE_VETO",
                },
                veto_reason=red_line_msg,
                is_red_line_rejection=True,
                red_line_reason=red_line_msg,
            )

        conf = float(indictment.confidence)
        if conf < CONFIDENCE_LOW_THRESHOLD:
            verdict = "DOWNGRADED"
            approved_action = "observe"
            tier = "LOW"
            reason = f"Düşük model güven skoru (%{int(conf*100)} < %{int(CONFIDENCE_LOW_THRESHOLD*100)}); müdahale edilmedi, gözleme alındı."
        elif conf < CONFIDENCE_HIGH_THRESHOLD:
            verdict = "DOWNGRADED"
            approved_action = "rate_limit"
            tier = "MEDIUM"
            reason = f"Orta model güven skoru (%{int(conf*100)}); tam engelleme yerine ihtiyati hız sınırlaması (rate_limit) uygulandı."
        else:
            verdict = "APPROVED"
            approved_action = indictment.candidate_action
            tier = "HIGH"
            reason = f"Yüksek model güven skoru (%{int(conf*100)}) ile '{approved_action}' onaylandı."

        guardrail_checks = {
            "allowlist": {
                "target": target_ip,
                "is_protected": is_protected,
                "can_safely_block": can_safely_block,
                "passed": can_safely_block and not is_protected and target_ip not in ALLOWLIST,
            },
            "confidence_gate": {
                "confidence": conf,
                "threshold_min": CONFIDENCE_LOW_THRESHOLD,
                "threshold_high": CONFIDENCE_HIGH_THRESHOLD,
                "tier": tier,
                "verdict": verdict,
                "action": approved_action,
            },
        }

        system_state.log_thought(
            "MÜFETTİŞ",
            f"⚖️ [Denetim Hükmü]: [{verdict}] ➔ Eylem: {approved_action} (Hedef: {target_ip or 'Yok'}) | {reason}",
            level="INFO" if verdict == "APPROVED" else "WARN",
        )

        return VerificationReport(
            verdict=verdict,
            approved_action=approved_action,
            target=target_ip,
            ttl_seconds=DEFAULT_QUARANTINE_TTL if approved_action != "observe" else 0,
            allowlist_passed=True,
            verifier_thought=reason,
            service_impact="Sistem kararlı",
            guardrail_checks=guardrail_checks,
            veto_reason="",
            is_red_line_rejection=False,
            red_line_reason="",
        )
