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
            return VerificationReport(
                verdict="APPROVED",
                approved_action="observe",
                target="",
                ttl_seconds=0,
                allowlist_passed=True,
                verifier_thought="Sakin trafik/meşru kullanıcı izdihamı teşhisi doğrulandı. Sistem normal parametrelerle çalışmaya devam ediyor.",
                service_impact="Normal trafik akışı",
                guardrail_checks={
                    "allowlist": {"status": "PASS", "is_protected": False},
                    "flash_crowd_filter": {"status": "PASS", "is_flash_crowd": indictment.threat_type == "FLASH_CROWD"},
                    "confidence_gate": {"status": "PASS", "verdict": "APPROVED", "action": "observe"}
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
                    "status": "RED_LINE_VETO"
                },
                veto_reason=red_line_msg,
                is_red_line_rejection=True,
                red_line_reason=red_line_msg
            )

        # 3. Flash Crowd Denetimi: Trafik DAĞITIKSA ve hata oranı sıfırsa masum müşteriyi koru
        is_flash_crowd = False
        top_share = 0.0
        uniq_count = 1
        if current_window and current_window.total_requests > 0:
            uniq_count = current_window.unique_ips
            if current_window.top_ips:
                top_share = current_window.top_ips[0].req_count / current_window.total_requests
            if current_window.unique_ips >= 5 and current_window.error_rate <= 0.05 and (current_window.req_per_sec >= 20.0 or current_window.total_requests >= 60):
                is_flash_crowd = True
        elif traffic_summary and traffic_summary.get("total_requests", 0) > 0:
            uniq_count = traffic_summary.get("unique_ips_count", 1)
            if traffic_summary.get("top_ips"):
                top_share = traffic_summary["top_ips"][0].get("share_pct", 0.0) / 100.0
            if traffic_summary.get("unique_ips_count", 0) >= 5 and traffic_summary.get("avg_error_rate", 1.0) <= 0.05 and (traffic_summary.get("avg_rps", 0) >= 20.0 or traffic_summary.get("total_requests", 0) >= 60):
                is_flash_crowd = True

        # Tek bir IP trafiğin %35'inden fazlasını kaplıyorsa bu Flash Crowd değil, tekil IP saldırısıdır
        if is_flash_crowd and top_share < 0.35:
            post = "Trafik tek bir IP tarafından domine edilmiyor, çok sayıda tekil istemci mevcut. Meşru Flash Crowd doğrulandı, engelleme VETO EDİLDİ."
            system_state.log_thought(
                "MÜFETTİŞ",
                "🛡️ YANLIŞ ALARM VETOSU: Dağıtık meşru Flash Crowd tespit edildi, engelleme reddedildi.",
                level="WARN"
            )
            return VerificationReport(
                verdict="VETOED",
                approved_action="observe",
                target=target_ip,
                ttl_seconds=0,
                allowlist_passed=True,
                verifier_thought=post,
                service_impact="Kullanıcılar kesintisiz hizmet alıyor",
                guardrail_checks={
                    "allowlist": {"passed": True},
                    "flash_crowd_filter": {"is_flash_crowd": True, "top_share": round(top_share, 3), "unique_ips": uniq_count, "passed": False},
                    "status": "FLASH_CROWD_VETO"
                },
                veto_reason="Meşru Flash Crowd (indirim izdihamı); masum kullanıcı trafiği korundu."
            )

        # 3.1. DoS Düşük Hacim Denetimi: Düşük trafik hızında DoS iddiası kabul edilemez
        is_low_volume_dos = False
        if indictment.threat_type == "DOS" and current_window:
            if current_window.req_per_sec < 10.0 and current_window.total_requests < 25:
                is_low_volume_dos = True
                system_state.log_thought(
                    "MÜFETTİŞ",
                    f"🛡️ YANLIŞ ALARM VETOSU: Düşük hacimli trafik ({current_window.req_per_sec:.1f} req/s) DoS olamaz, engelleme reddedildi.",
                    level="WARN"
                )
                return VerificationReport(
                    verdict="VETOED",
                    approved_action="observe",
                    target=target_ip,
                    ttl_seconds=0,
                    allowlist_passed=True,
                    verifier_thought="Düşük hacimli trafik DoS sayılamaz.",
                    service_impact="Normal trafik akışı korundu",
                    guardrail_checks={
                        "allowlist": {"passed": True},
                        "low_volume_dos_filter": {"req_per_sec": round(current_window.req_per_sec, 1), "passed": False},
                        "status": "LOW_VOLUME_DOS_VETO"
                    },
                    veto_reason="Düşük hacimli trafik DoS değildir; masum kullanıcı trafiği korundu."
                )

        # 4. Neural Confidence & Guardrail Auditor
        conf = float(indictment.confidence)
        if conf < 0.65:
            verdict = "DOWNGRADED"
            approved_action = "observe"
            reason = f"Düşük model güven skoru (%{int(conf*100)} < %65); yanlış alarm riski nedeniyle müdahale edilmedi, gözleme alındı."
        elif conf < 0.82:
            verdict = "DOWNGRADED"
            approved_action = "rate_limit"
            reason = f"Orta model güven skoru (%{int(conf*100)}); tam engelleme yerine ihtiyati hız sınırlaması (rate_limit) uygulandı."
        else:
            verdict = "APPROVED"
            approved_action = indictment.candidate_action
            reason = f"Yüksek model güven skoru (%{int(conf*100)}) ve doğrulanmış adli delil ile '{approved_action}' onaylandı."

        # Red Line Safety Check
        if is_protected or not can_safely_block or target_ip in ALLOWLIST:
            verdict = "VETOED"
            approved_action = "observe"
            reason = f"Kırmızı çizgi engeli: '{target_ip}' korumalıdır. Karar VETO edildi."
            system_state.add_red_line_rejection(target_ip, indictment.candidate_action, reason)

        guardrail_checks = {
            "allowlist": {
                "target": target_ip,
                "is_protected": is_protected,
                "can_safely_block": can_safely_block,
                "passed": can_safely_block and not is_protected and target_ip not in ALLOWLIST
            },
            "flash_crowd_filter": {
                "is_flash_crowd": is_flash_crowd,
                "unique_ips": uniq_count,
                "top_share": round(top_share, 3),
                "passed": True
            },
            "low_volume_dos_filter": {
                "passed": not is_low_volume_dos,
                "req_per_sec": round(current_window.req_per_sec, 1) if current_window else 0.0
            },
            "confidence_gate": {
                "confidence": conf,
                "threshold_min": 0.65,
                "threshold_high": 0.82,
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
            allowlist_passed=(can_safely_block and not is_protected and target_ip not in ALLOWLIST),
            verifier_thought=reason,
            service_impact="Sistem kararlı" if verdict != "ERROR" else "Eylem uygulanmadı",
            guardrail_checks=guardrail_checks,
            veto_reason=reason if verdict == "VETOED" else "",
            is_red_line_rejection=(is_protected or not can_safely_block or target_ip in ALLOWLIST),
            red_line_reason=reason if (is_protected or not can_safely_block) else "",
            is_fallback=False
        )
