from typing import Optional, Dict, Any
from agents.config import ALLOWLIST
from agents.models import WindowStats, IndictmentReport, VerificationReport
from agents.security import check_allowlist
from agents.state import system_state


class VerifierAgent:
    """
    Bağımsız Siber Güvenlik Denetçisi ve Guardrail Müfettişi (Verifier):

    Mimari & Görev:
      - CyberHybridNet modelinin ürettiği aday kararı bağımsız bir denetim süzgecinden geçirir.
      - Altyapının kendi kendine zarar vermesini (self-harm), altyapı kilitlenmelerini
        ve masum kullanıcıların (Flash Crowd) mağdur edilmesini engeller.

    Kırmızı Çizgi Güvenlik Duvarı (Red Line Guardrails):
      - Korumalı altyapı bileşenleri (ALLOWLIST: gateway, auth, order, payment vb.)
        asla engellenemez (can_safely_block=False). Korumalı bileşene yönelik herhangi
        bir engelleme/izolasyon teklifi KESİNLİKLE VETO edilir.

    Güven Eşiği ve Kural Filtreleri:
      - Model güven skoru (confidence) eşiklerle kıyaslanır:
        * conf >= 0.82: APPROVED (Tam onay)
        * 0.65 <= conf < 0.82: DOWNGRADED (İhtiyati hız sınırlaması / rate_limit)
        * conf < 0.65: DOWNGRADED (Gözleme alma / observe)
    """

    def __init__(self, *args, **kwargs):
        pass

    def audit(
        self,
        indictment: IndictmentReport,
        current_window: Optional[WindowStats] = None,
        traffic_summary: Optional[dict] = None
    ) -> VerificationReport:
        """
        Analist suçlama raporunu (IndictmentReport) çok aşamalı güvenlik süzgecinden geçirerek denetler.
        """
        # 0. Analist seviyesinde hata varsa doğrudan ERROR dön
        if indictment.threat_type == "ERROR" or getattr(indictment, "is_fallback", False) and getattr(indictment, "fallback_type", "") in ("LLM_ERROR", "STEP_LIMIT", "MISSING_DECISION_FIELD"):
            err_text = getattr(indictment, "error", "") or "Analiz hatası: Geçersiz teşhis."
            return VerificationReport(
                verdict="ERROR",
                approved_action="observe",
                target="",
                ttl_seconds=0,
                allowlist_passed=True,
                verifier_thought=err_text,
                service_impact="Eylem uygulanmadı (Hata durumu)",
                veto_reason=err_text,
                is_fallback=True,
                fallback_type=getattr(indictment, "fallback_type", "ANALYST_ERROR"),
                error=err_text
            )

        # 1. Normal trafik veya Flash Crowd ise: aktif ağ müdahalesine gerek yok
        if not indictment.is_threat or indictment.threat_type in ["NORMAL", "FLASH_CROWD"]:
            conf = float(indictment.confidence)
            tier = "HIGH" if conf >= 0.82 else ("MEDIUM" if conf >= 0.65 else "LOW")
            return VerificationReport(
                verdict="APPROVED",
                approved_action="observe",
                target="",
                ttl_seconds=0,
                allowlist_passed=True,
                verifier_thought="Sakin meşru trafik / kullanıcı izdihamı teşhisi doğrulandı. Sistem normal izleme modunda.",
                service_impact="Normal trafik akışı",
                guardrail_checks={
                    "allowlist": {"status": "PASS", "is_protected": False, "passed": True},
                    "confidence_gate": {
                        "status": "PASS",
                        "confidence": conf,
                        "threshold_min": 0.65,
                        "threshold_high": 0.82,
                        "tier": tier,
                        "verdict": "APPROVED",
                        "action": "observe"
                    }
                },
                veto_reason=""
            )

        target_ip = indictment.target_ip
        if not target_ip and current_window and current_window.top_ips:
            target_ip = current_window.top_ips[0].ip

        # 2. Ön Denetim: Allowlist Kırmızı Çizgi Kontrolü
        allowlist_res = check_allowlist(target_ip)
        is_protected = allowlist_res.get("is_protected", False)
        can_safely_block = allowlist_res.get("can_safely_block", not is_protected)

        # Kritik Güvenlik Duvarı Reddi (Red Line Rejection)
        if is_protected or not can_safely_block or target_ip in ALLOWLIST:
            red_line_msg = f"KIRMIZI ÇİZGİ ENGELİ: '{target_ip}' korumalı sistem altyapı bileşenidir (can_safely_block=False). Asla engellenemez!"
            system_state.add_red_line_rejection(target_ip, indictment.candidate_action, red_line_msg)
            post = f"check_allowlist '{target_ip}' adresinin korumalı sistem bileşeni olduğunu kanıtladı. Sistemin kendi kendini kilitlemesi engellendi; teklif KESİNLİKLE VETO EDİLDİ."
            return VerificationReport(
                verdict="VETOED",
                approved_action="observe",
                target=target_ip,
                ttl_seconds=0,
                allowlist_passed=False,
                verifier_thought=post,
                service_impact="Kritik sistem korundu",
                guardrail_checks={
                    "allowlist": {"target": target_ip, "is_protected": is_protected, "can_safely_block": can_safely_block, "passed": False},
                    "confidence_gate": {
                        "confidence": float(indictment.confidence),
                        "threshold_min": 0.65,
                        "threshold_high": 0.82,
                        "tier": "VETOED",
                        "verdict": "VETOED",
                        "action": "observe"
                    },
                    "status": "RED_LINE_VETO"
                },
                veto_reason=red_line_msg,
                is_red_line_rejection=True,
                red_line_reason=red_line_msg
            )

        # 3. Neural Confidence Eşik Denetimi
        conf = float(indictment.confidence)
        if conf < 0.65:
            verdict = "DOWNGRADED"
            approved_action = "observe"
            tier = "LOW"
            reason = f"Düşük model güven skoru (%{int(conf*100)} < %65); yanlış alarm riski nedeniyle müdahale edilmedi, gözleme alındı."
        elif conf < 0.82:
            verdict = "DOWNGRADED"
            approved_action = "rate_limit"
            tier = "MEDIUM"
            reason = f"Orta model güven skoru (%{int(conf*100)}); tam engelleme yerine ihtiyati hız sınırlaması (rate_limit) uygulandı."
        else:
            verdict = "APPROVED"
            approved_action = indictment.candidate_action
            tier = "HIGH"
            reason = f"Yüksek model güven skoru (%{int(conf*100)}) ve doğrulanmış model teşhisi ile '{approved_action}' onaylandı."

        guardrail_checks = {
            "allowlist": {
                "target": target_ip,
                "is_protected": is_protected,
                "can_safely_block": can_safely_block,
                "passed": can_safely_block and not is_protected and target_ip not in ALLOWLIST
            },
            "confidence_gate": {
                "confidence": conf,
                "threshold_min": 0.65,
                "threshold_high": 0.82,
                "tier": tier,
                "verdict": verdict,
                "action": approved_action
            }
        }

        system_state.log_thought(
            "MÜFETTİŞ",
            f"⚖️ [Denetim Hükmü]: [{verdict}] ➔ Eylem: {approved_action} (Hedef: {target_ip or 'Yok'}) | {reason}",
            level="INFO" if verdict == "APPROVED" else "WARN"
        )

        return VerificationReport(
            verdict=verdict,
            approved_action=approved_action,
            target=target_ip,
            ttl_seconds=30 if verdict == "APPROVED" else 0,
            allowlist_passed=True,
            verifier_thought=reason,
            service_impact="Sistem kararlı" if verdict != "ERROR" else "Eylem uygulanmadı",
            guardrail_checks=guardrail_checks,
            veto_reason=reason if verdict == "VETOED" else "",
            is_red_line_rejection=False,
            red_line_reason="",
            is_fallback=False
        )
