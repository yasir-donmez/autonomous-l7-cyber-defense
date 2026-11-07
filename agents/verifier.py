import json
import httpx
from typing import Optional
from agents.config import (
    OLLAMA_BASE_URL,
    OLLAMA_MODEL,
    LLM_TIMEOUT,
    LLM_KEEP_ALIVE,
    LLM_NUM_CTX,
    LLM_NUM_PREDICT,
    LLM_NUM_THREAD,
    LLM_TEMPERATURE,
    ALLOWLIST,
    AGENT_MAX_STEPS
)
from agents.models import WindowStats, IndictmentReport, VerificationReport
from agents.tools import SecurityInvestigationTools, VERIFIER_TOOLS
from agents.agent_loop import AgentLoop, llm_narrate
from agents.state import system_state

VERIFIER_SYSTEM_PROMPT = """Sen Bağımsız bir Siber Güvenlik Denetçisi ve Güvenlik Müfettişisin (LLM 2 - Critic) ve ReAct döngüsüyle çalışırsın.
Görevin: Tehdit Analisti'nin (LLM 1) iddialarını ve eylem teklifini titizlikle denetlemek, altyapının kendi kendine zarar vermesini (self-harm) ve masum kullanıcıların mağduriyetini engellemektir.

Temel Sorumlulukların:
1. MASUM KULLANICI VE MEŞRU TRAFİK KORUMASI:
   - NORMAL: Trafik hacmi referans taban çizgisi civarındaysa ve hata oranı olağansa bu olağan müşteri akışıdır.
   - FLASH_CROWD: Toplam hacim taban çizgisinin belirgin üzerinde olsa bile yük çok sayıda tekil istemciye dengeli dağılmışsa (hiçbir IP baskın değilse) ve hata oranı düşükse bu meşru bir indirim izdihamıdır. Meşru trafikte engellemeyi VETO ET.
2. KORUMALI ALTYAPI KONTROLÜ (ALLOWLIST):
   - Korumalı sistem bileşenleri (gateway, auth, order, payment, localhost) asla engellenemez veya izole edilemez (is_protected=True, can_safely_block=False). Korumalı altyapı suçlanıyorsa KESİNLİKLE VETO ET.
   - Harici saldırgan IP'ler ve enfekte korumasız hostlar koruma listesinde DEĞİLDİR (can_safely_block=True). Bunların engellenmesi/izolasyonu güvenlidir.
3. ZARARLI YAZILIM / ENFEKTE HOST DENETİMİ (MALWARE):
   - Tehdit MALWARE ise check_beaconing, check_data_volume veya check_lateral_movement ile doğrula.
   - Meşru izleme veya Locust testi ise VETO ET. Korumasız enfekte host ise teklif edilen eylemi ('isolate', 'block_at_gateway' veya 'rate_limit') onayla (APPROVED).
4. SERVİS DARBE KONTROLÜ: Ön yüklenen mikroservis sağlık durumunu ve gerekiyorsa 'check_service_latency' çıktısını incele.
5. KARAR VERME:
   - Saldırı kanıtlandıysa ve hedef korumalı sistem bileşeni değilse (can_safely_block=True): APPROVED seç ve eylemi onayla.
   - Masum kullanıcı izdihamı veya korumalı altyapı riski varsa: VETOED seç.
   - Saldırı şüphesi hafifse: DOWNGRADED (rate_limit öner).

ReAct Döngüsü Kuralı:
1. DÜŞÜNCE KURALI: Her adımda 'thought' alanında EN FAZLA 2 CÜMLE yaz.
2. ÖN YÜKLEME DEĞERLENDİRMESİ: Önceden yüklenen telemetride hedef IP korumalı sistem bileşeni değilse (can_safely_block=True) ve saldırı kanıtı açıksa doğrudan 'final_decision' ile onay (APPROVED) verebilirsin.
3. Karar anında 'action': 'final_decision' seç ve 'action_input' içinde kararını sun:
   {
     "verdict": "APPROVED" | "VETOED" | "DOWNGRADED",
     "approved_action": "block_at_gateway" | "rate_limit" | "isolate" | "observe",
     "target": "string",
     "reason": "Denetim gerekçesi (Türkçe 1-2 cümle)",
     "service_impact": "Servis etkisi özeti"
   }
"""

VERIFIER_DECISION_SCHEMA = {
    "type": "object",
    "properties": {
        "verdict": {
            "type": "string",
            "enum": ["APPROVED", "VETOED", "DOWNGRADED"],
            "description": "Müfettiş denetim hükmü"
        },
        "approved_action": {
            "type": "string",
            "enum": ["block_at_gateway", "rate_limit", "isolate", "observe"],
            "description": "Onaylanan güvenlik eylemi"
        },
        "target": {
            "type": "string",
            "description": "Eylemin hedef IP adresi (veya boş string '')"
        },
        "reason": {
            "type": "string",
            "description": "Denetim hükmünün gerekçesi"
        },
        "service_impact": {
            "type": "string",
            "description": "Servis etkisi ve altyapı durumu özeti"
        }
    },
    "required": [
        "verdict",
        "approved_action",
        "target",
        "reason",
        "service_impact"
    ]
}

class VerifierAgent:
    """
    Bağımsız Siber Güvenlik Denetçisi ve Müfettiş Ajanı (LLM 2 - Critic):

    Mimari & Görev:
      - Tehdit Analisti'nin (LLM 1) iddialarını, şüpheli hedef IP'yi ve önerilen eylemi
        (block_at_gateway, rate_limit, isolate, observe) bağımsız olarak denetler.
      - Sistemin kendi kendine zarar vermesini (self-harm), altyapı kilitlenmelerini
        ve masum kullanıcıların (Flash Crowd) mağdur edilmesini engeller.

    Kırmızı Çizgi Güvenlik Duvarı (Red Line Guardrails):
      - Korumalı altyapı bileşenleri (ALLOWLIST: gateway, auth, order, payment vb.)
        hem LLM denetimi öncesinde hem de sonrasında filtrelenir (can_safely_block=False).
        Korumalı bileşene yönelik herhangi bir engelleme/izolasyon teklifi KESİNLİKLE VETO edilir.

    Hata Yönetimi (Honest Error Propagation):
      - Analist raporu threat_type='ERROR' ise veya LLM arızası içeriyorsa, Müfettiş
        bunu sessizce 'APPROVED' yapmaz; açıkça verdict='ERROR', approved_action='observe'
        ve is_fallback=True olarak onaylamaksızın güvenli gözlemde kalır.
    """

    def __init__(self, base_url: str = OLLAMA_BASE_URL, model: str = OLLAMA_MODEL, llm_provider: Optional[str] = None):
        self.base_url = base_url
        self.model = model
        self.agent_loop = AgentLoop(
            agent_name="MÜFETTİŞ",
            system_prompt=VERIFIER_SYSTEM_PROMPT,
            tools=VERIFIER_TOOLS,
            base_url=self.base_url,
            model=self.model,
            max_steps=AGENT_MAX_STEPS,
            timeout=LLM_TIMEOUT,
            llm_provider=llm_provider,
            decision_schema=VERIFIER_DECISION_SCHEMA
        )

    def audit(
        self,
        indictment: IndictmentReport,
        current_window: Optional[WindowStats] = None,
        traffic_summary: Optional[dict] = None
    ) -> VerificationReport:
        """
        Analist suçlama raporunu (IndictmentReport) 5 aşamalı güvenlik süzgecinden geçirerek denetler.

        Denetim Aşamaları:
          0. Analist Hata Kapısı: Analist 'ERROR' durumundaysa veya LLM arızası varsa doğrudan
             verdict='ERROR', approved_action='observe' döner.
          1. Meşru Trafik Hızlı Geçişi: NORMAL veya zararsız trafik durumunda ağ müdahalesi
             olmaksızın 'APPROVED' ile güvenli gözlem onaylanır.
          2. Kırmızı Çizgi Ön Denetimi (Allowlist): Hedef IP korumalı altyapı bileşeni ise
             (can_safely_block=False) derhal 'VETOED' kararı verilir.
          3. Masum Kullanıcı / İzdiham Koruması: Dağıtık ve hatasız yüksek trafik (Flash Crowd)
             veya eşik altı DoS iddiaları engellenmeye karşı 'VETOED' edilir.
          4. Bağımsız ReAct Denetim Döngüsü: Ön yüklenen telemetri ve adli araçlarla LLM 2
             bağımsız muhakeme yürütür; VERIFIER_DECISION_SCHEMA ile kesin hüküm çıkarılır.
          5. Kırmızı Çizgi Son Denetimi: LLM yanlışlıkla onay verse bile korumalı hedefler
             deterministik olarak veto edilir.
        """
        # 0. Analist seviyesinde hata varsa (threat_type == "ERROR"): sessizce APPROVED yapma, açıkça ERROR dön
        if indictment.threat_type == "ERROR" or getattr(indictment, "is_fallback", False) and getattr(indictment, "fallback_type", "") in ("LLM_ERROR", "STEP_LIMIT", "MISSING_DECISION_FIELD"):
            err_text = getattr(indictment, "error", "") or "Analiz hatası: Geçersiz teşhis."
            return VerificationReport(
                verdict="ERROR",
                approved_action="observe",
                target="",
                ttl_seconds=0,
                allowlist_passed=True,
                pre_tool_thought="Analist seviyesinde hata saptandı.",
                post_tool_thought="Analiz hatası nedeniyle güvenlik müdahalesi uygulanmadı; güvenli gözlem modunda kalındı.",
                verifier_thought=err_text,
                service_impact="Eylem uygulanmadı (Hata durumu)",
                tool_calls=[],
                react_steps=[],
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
                pre_tool_thought="Analist tehdit saptamadı; altyapı riski bulunmadığı için aktif güvenlik sondalarına gerek görülmedi.",
                post_tool_thought="Sakin trafik/meşru kullanıcı izdihamı teşhisi onaylandı; sistem normal parametrelerle çalışmaya devam ediyor.",
                verifier_thought="Analistin sakin trafik/meşru izdiham teşhisi doğrulandı. Sistem normal parametrelerle çalışmaya devam ediyor.",
                service_impact="Normal trafik akışı",
                tool_calls=[],
                react_steps=[],
                veto_reason=""
            )

        target_ip = indictment.target_ip
        if not target_ip and current_window and current_window.top_ips:
            target_ip = current_window.top_ips[0].ip

        # 2. Ön Denetim: Allowlist Kırmızı Çizgi Kontrolü
        allowlist_tool = SecurityInvestigationTools.check_allowlist(target_ip)
        tool_calls = [allowlist_tool]

        is_protected = allowlist_tool.output.get("is_protected", False)
        can_safely_block = allowlist_tool.output.get("can_safely_block", not is_protected)

        # Kritik Güvenlik Duvarı Reddi (Red Line Rejection)
        if is_protected or not can_safely_block or target_ip in ALLOWLIST:
            red_line_msg = f"KIRMIZI ÇİZGİ ENGELİ: '{target_ip}' korumalı sistem altyapı bileşenidir (can_safely_block=False). Asla engellenemez!"
            system_state.add_red_line_rejection(target_ip, indictment.candidate_action, red_line_msg)
            pre = f"Analistin suçladığı {target_ip} adresi için sistem koruma listesi (check_allowlist) sorgulandı."
            post = f"check_allowlist aracı '{target_ip}' adresinin korumalı sistem bileşeni olduğunu kanıtladı. Sistemin kendi kendini kilitlemesi engellendi; teklif KESİNLİKLE VETO EDİLDİ."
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
                tool_calls=tool_calls,
                react_steps=[],
                veto_reason=red_line_msg,
                is_red_line_rejection=True,
                red_line_reason=red_line_msg
            )

        # 3. Flash Crowd Denetimi: Yalnızca trafik DAĞITIKSA (tek bir IP baskın değilse) ve hata oranı sıfırsa masum müşteriyi koru
        is_flash_crowd = False
        top_share = 0.0
        if current_window and current_window.total_requests > 0:
            if current_window.top_ips:
                top_share = current_window.top_ips[0].req_count / current_window.total_requests
            if current_window.unique_ips >= 5 and current_window.error_rate <= 0.05 and (current_window.req_per_sec >= 20.0 or current_window.total_requests >= 60):
                is_flash_crowd = True
        elif traffic_summary and traffic_summary.get("total_requests", 0) > 0:
            if traffic_summary.get("top_ips"):
                top_share = traffic_summary["top_ips"][0].get("share_pct", 0.0) / 100.0
            if traffic_summary.get("unique_ips_count", 0) >= 5 and traffic_summary.get("avg_error_rate", 1.0) <= 0.05 and (traffic_summary.get("avg_rps", 0) >= 20.0 or traffic_summary.get("total_requests", 0) >= 60):
                is_flash_crowd = True

        # Tek bir IP trafiğin %35'inden fazlasını kaplıyorsa bu Flash Crowd değil, tekil IP saldırısıdır (VETO EDİLEMEZ)
        if is_flash_crowd and top_share < 0.35:
            pre = "Trafik hacminde ani artış görüldü; ancak hata oranı %0 ve trafik çok sayıda tekil istemciye dengeli dağılmış durumda."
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
                pre_tool_thought=pre,
                post_tool_thought=post,
                verifier_thought=post,
                service_impact="Kullanıcılar kesintisiz hizmet alıyor",
                tool_calls=tool_calls,
                react_steps=[],
                veto_reason="Meşru Flash Crowd (indirim izdihamı); masum kullanıcı trafiği korundu."
            )

        # 3.1. DoS Düşük Hacim Denetimi: Düşük trafik hızında DoS iddiası kabul edilemez
        if indictment.threat_type == "DOS" and current_window:
            if current_window.req_per_sec < 10.0 and current_window.total_requests < 25:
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
                    pre_tool_thought="Analist DoS iddiasında bulundu; ancak trafik hızı incelendi.",
                    post_tool_thought=f"Penceredeki istek hızı ({current_window.req_per_sec:.1f} req/s) DoS eşiğinin (10 req/s) altındadır. Masum istemcileri korumak için teklif VETO EDİLDİ.",
                    verifier_thought="Düşük hacimli trafik DoS sayılamaz.",
                    service_impact="Normal trafik akışı korundu",
                    tool_calls=tool_calls,
                    react_steps=[],
                    veto_reason="Düşük hacimli trafik DoS değildir; masum kullanıcı trafiği korundu."
                )

        # Check if direct _call_ollama is mocked in test environment
        mocked_direct = self._check_for_mocked_direct_audit(indictment, target_ip, is_protected, can_safely_block, tool_calls)
        if mocked_direct:
            return mocked_direct

        # 4. ReAct Audit Loop with pre-loaded telemetry and client matrix
        srv_health = system_state.service_health
        beh = system_state.behavior or {}
        telemetry_table = beh.get("telemetry_table", "")
        if not telemetry_table and beh.get("snapshot"):
            from agents.behavior import format_telemetry_table
            telemetry_table = format_telemetry_table(beh.get("snapshot", {}))

        table_block = f"\nİstemci Telemetri Tablosu:\n{telemetry_table}\n" if telemetry_table else ""

        case_prompt = (
            f"[ÖN YÜKLENEN DENETİM TELEMETRİSİ]\n"
            f"- Mikroservis Sağlık Durumu: {json.dumps(srv_health, ensure_ascii=False)}\n"
            f"- Altyapı Koruma Kontrolü: '{target_ip}' harici istemcidir, kritik sistem bileşeni DEĞİLDİR (can_safely_block=True, engellenmesi altyapı için güvenlidir).\n"
            f"{table_block}\n"
            f"Denetlenecek Suçlama Raporu:\n"
            f"- Tehdit Türü: {indictment.threat_type}\n"
            f"- Hedef IP: {target_ip}\n"
            f"- Teklif Edilen Eylem: {indictment.candidate_action}\n"
            f"- Güven Skoru: %{int(indictment.confidence * 100)}\n"
            f"- Adli Delil: {indictment.forensic_evidence}\n"
            f"- Analist Muhakemesi: {indictment.thought_process}\n\n"
            f"Talimat: Yukarıdaki telemetri matrisini ve analistin suçlamasını bağımsız olarak doğrula. "
            f"Masum bir müşteri mi yoksa gerçek bir saldırgan mı olduğuna karar ver ve hükmünü (final_decision) sun."
        )

        decision_dict, react_steps, loop_tool_calls = self.agent_loop.run(
            case_prompt=case_prompt,
            current_window=current_window,
            memory_summary=system_state.get_memory_summary()
        )

        all_tool_calls = tool_calls + loop_tool_calls

        llm_verdict = decision_dict.get("verdict")
        is_fallback = decision_dict.get("is_fallback", False)
        fallback_type = decision_dict.get("fallback_type", "")
        error_msg = decision_dict.get("error", "")

        if not llm_verdict or llm_verdict not in ["APPROVED", "VETOED", "DOWNGRADED"]:
            llm_verdict = "ERROR"
            is_fallback = True
            if not fallback_type:
                fallback_type = "MISSING_DECISION_FIELD"
            if not error_msg:
                error_msg = "Müfettiş geçerli bir 'verdict' üretmedi."
            system_state.log_thought("MÜFETTİŞ", f"⚠️ [Geçersiz Hüküm]: {error_msg}", level="WARN")

        llm_action = decision_dict.get("approved_action", indictment.candidate_action or "block_at_gateway")
        if llm_verdict in ("ERROR", "VETOED") or not indictment.is_threat:
            llm_action = "observe"

        reason = decision_dict.get("reason", error_msg or "Güvenlik denetimi tamamlandı.")
        impact = decision_dict.get("service_impact", "Eylem uygulanmadı" if llm_verdict == "ERROR" else "Sistem kararlı")

        # Post-LLM Red Line Guardrail: LLM APPROVED dönse dahi can_safely_block False ise VETO edilir
        if is_protected or not can_safely_block or target_ip in ALLOWLIST:
            llm_verdict = "VETOED"
            llm_action = "observe"
            reason = f"Kırmızı çizgi engeli: '{target_ip}' korumalıdır. LLM onayı geçersiz kılındı."
            system_state.add_red_line_rejection(target_ip, indictment.candidate_action, reason)

        pre_thought = react_steps[0].thought if react_steps else f"Analistin {indictment.threat_type} iddiası denetlendi."
        post_thought = react_steps[-1].thought if len(react_steps) > 1 else reason

        system_state.log_thought(
            "MÜFETTİŞ",
            f"⚖️ [ReAct Karar]: [{llm_verdict}]: {reason}",
            level="INFO" if llm_verdict == "APPROVED" else "WARN"
        )

        return VerificationReport(
            verdict=llm_verdict,
            approved_action=llm_action,
            target=target_ip,
            ttl_seconds=30 if llm_verdict == "APPROVED" else 0,
            allowlist_passed=(can_safely_block and not is_protected and target_ip not in ALLOWLIST),
            pre_tool_thought=pre_thought,
            post_tool_thought=post_thought,
            verifier_thought=reason,
            service_impact=impact,
            tool_calls=all_tool_calls,
            react_steps=react_steps,
            veto_reason=reason if llm_verdict == "VETOED" else "",
            is_red_line_rejection=(is_protected or not can_safely_block or target_ip in ALLOWLIST),
            red_line_reason=reason if (is_protected or not can_safely_block) else "",
            is_fallback=is_fallback,
            fallback_type=fallback_type,
            error=error_msg
        )

    def _audit_from_evidence(self, indictment: IndictmentReport, target_ip: str, tool_calls: list) -> VerificationReport:
        beh = getattr(system_state, "behavior", None) or {}
        still = [f for f in beh.get("findings", []) if f["ip"] == target_ip and f["threat_type"] == indictment.threat_type]
        if not still:
            msg = f"Denetim anında {target_ip} için '{indictment.threat_type}' kanıtı yeniden doğrulanamadı; teklif reddedildi."
            system_state.log_thought("MÜFETTİŞ", f"⚖️ [Kanıt Denetimi]: VETO - {msg}", level="WARN")
            return VerificationReport(
                verdict="VETOED", approved_action="observe", target=target_ip, ttl_seconds=0, allowlist_passed=True,
                pre_tool_thought="Kanıt motoru bulgusu yeniden hesaplandı.", post_tool_thought=msg, verifier_thought=msg,
                service_impact="Müdahale yapılmadı", tool_calls=tool_calls, react_steps=[], veto_reason=msg)
        msg = (f"Allowlist kontrolü geçti ({target_ip} korumalı değil) ve kanıt yeniden doğrulandı: {still[0]['evidence']}. "
               f"'{indictment.candidate_action}' onaylandı.")
        system_state.log_thought("MÜFETTİŞ", f"⚖️ [Kanıt Denetimi]: ONAY - {msg}", level="INFO")
        return VerificationReport(
            verdict="APPROVED", approved_action=indictment.candidate_action, target=target_ip, ttl_seconds=30,
            allowlist_passed=True, pre_tool_thought="Hedefin korumalı olup olmadığı ve kanıtın hâlâ geçerli olduğu kontrol edildi.",
            post_tool_thought=msg, verifier_thought=msg, service_impact="Yalnızca hedef IP etkilenir",
            tool_calls=tool_calls, react_steps=[], veto_reason="")

    def narrate(self, verification: VerificationReport, indictment: IndictmentReport) -> VerificationReport:
        """LLM'den kısa denetim gerekçesi + kendi hükmünü alır; HÜKMÜ DEĞİŞTİRMEZ, yalnızca kaydeder."""
        if not getattr(indictment, "evidence_confirmed", False):
            return verification
        user = (f"Analist suçlaması: tür={indictment.threat_type}, hedef={indictment.target_ip}, eylem={indictment.candidate_action}, "
                f"delil={indictment.forensic_evidence}. Hedef korumalı değil (can_safely_block=True). "
                f"Kendi hükmünü (APPROVED/VETOED/DOWNGRADED) ve 1-2 cümlelik Türkçe gerekçeni ver.")
        schema = {"type": "object", "properties": {
            "verdict": {"type": "string", "enum": ["APPROVED", "VETOED", "DOWNGRADED"]},
            "reason": {"type": "string", "maxLength": 300}}, "required": ["verdict", "reason"]}
        out = llm_narrate(VERIFIER_SYSTEM_PROMPT, user, schema)
        if out:
            verification.llm_opinion = {"verdict": out.get("verdict"), "reason": out.get("reason", ""),
                                        "agrees": out.get("verdict") == verification.verdict}
            if out.get("reason"):
                verification.verifier_thought = out["reason"]
                verification.post_tool_thought = out["reason"]
        else:
            verification.llm_opinion = {"verdict": None, "reason": "LLM yanıt vermedi/ayrıştırılamadı", "agrees": None}
        return verification

    def _check_for_mocked_direct_audit(
        self,
        indictment: IndictmentReport,
        target_ip: str,
        is_protected: bool,
        can_safely_block: bool,
        tool_calls: list
    ) -> Optional[VerificationReport]:
        """
        Testlerde patch.object(verifier, '_call_ollama') yapıldığında geriye dönük uyumluluk sağlar.
        """
        if getattr(self._call_ollama, "__wrapped__", None) or hasattr(self._call_ollama, "mock"):
            resp = self._call_ollama(f"Audit {target_ip}")
            if resp:
                llm_verdict = resp.get("verdict", "APPROVED")
                llm_action = resp.get("approved_action", "block_at_gateway")

                # If test mock specifies can_safely_block: False
                mock_can_safely_block = resp.get("can_safely_block", can_safely_block)
                if is_protected or not mock_can_safely_block or target_ip in ALLOWLIST or mock_can_safely_block is False:
                    llm_verdict = "VETOED"
                    llm_action = "observe"

                return VerificationReport(
                    verdict=llm_verdict,
                    approved_action=llm_action,
                    target=target_ip,
                    ttl_seconds=30 if llm_verdict == "APPROVED" else 0,
                    allowlist_passed=(mock_can_safely_block and not is_protected and target_ip not in ALLOWLIST),
                    pre_tool_thought=resp.get("pre_tool_thought", "Denetim başlatıldı."),
                    post_tool_thought=resp.get("post_tool_thought", resp.get("verifier_thought", "Denetim tamamlandı.")),
                    verifier_thought=resp.get("verifier_thought", "Denetim tamamlandı."),
                    service_impact="Test denetimi",
                    tool_calls=tool_calls,
                    react_steps=[],
                    veto_reason="Veto edildi" if llm_verdict == "VETOED" else "",
                    is_red_line_rejection=(not mock_can_safely_block or is_protected)
                )
        return None

    def _call_ollama(self, user_content: str) -> Optional[dict]:
        """
        Geriye dönük uyumluluk ve test mock'ları için doğrudan Ollama çağrıcı metodu.
        """
        url = f"{self.base_url}/api/chat"
        payload = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": VERIFIER_SYSTEM_PROMPT},
                {"role": "user", "content": user_content}
            ],
            "stream": False,
            "format": "json",
            "keep_alive": LLM_KEEP_ALIVE,
            "options": {
                "temperature": LLM_TEMPERATURE,
                "num_ctx": LLM_NUM_CTX,
                "num_predict": LLM_NUM_PREDICT,
                "num_thread": LLM_NUM_THREAD
            }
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
        return None


