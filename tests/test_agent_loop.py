import pytest
from unittest.mock import patch
from agents.agent_loop import AgentLoop
from agents.tools import AgentTool, ToolCallRecord
from agents.models import WindowStats, IPStats, IndictmentReport, VerificationReport
from agents.responder import ResponderAgent
from agents.diagnostician import DiagnosticianAgent
from agents.verifier import VerifierAgent
from agents.state import SystemState


@pytest.fixture
def mock_tools():
    def dummy_read(ip: str = "127.0.0.1") -> ToolCallRecord:
        return ToolCallRecord(
            tool_name="dummy_read",
            arguments={"ip": ip},
            output={"inspected_ip": ip, "status": "clean"},
            duration_ms=1.5
        )

    tool = AgentTool(
        name="dummy_read",
        description="Test okuma aracı",
        parameters={"type": "object", "properties": {"ip": {"type": "string"}}},
        tool_type="read",
        func=dummy_read
    )
    return {"dummy_read": tool}


def test_agent_loop_schema_structure(mock_tools):
    """
    Şema alanları: thought, action, action_input.
    thought daima action'dan ÖNCE gelmeli ve action enum'unda araçlar + final_decision olmalıdır.
    """
    loop = AgentLoop(
        agent_name="TEST_AGENT",
        system_prompt="Test Prompt",
        tools=mock_tools
    )
    schema = loop.react_schema
    props = schema["properties"]

    prop_keys = list(props.keys())
    assert prop_keys[0] == "thought", "thought alanı action'dan önce gelmelidir!"
    assert prop_keys[1] == "action"
    assert prop_keys[2] == "action_input"

    assert "dummy_read" in props["action"]["enum"]
    assert "final_decision" in props["action"]["enum"]
    assert schema["required"] == ["thought", "action", "action_input"]


def test_agent_loop_success_with_tools_and_final_decision(mock_tools):
    """
    LLM önce bir araç çağırır, observation alır, ardından final_decision üretir.
    """
    loop = AgentLoop(
        agent_name="TEST_AGENT",
        system_prompt="Test Prompt",
        tools=mock_tools,
        max_steps=4
    )

    step1_response = {
        "thought": "IP adresini incelemek için dummy_read aracını çağırıyorum.",
        "action": "dummy_read",
        "action_input": {"ip": "172.18.0.5"}
    }
    step2_response = {
        "thought": "Gözlem temiz çıktı, saldırı tespit edilmedi.",
        "action": "final_decision",
        "action_input": {
            "threat_type": "NORMAL",
            "is_threat": False,
            "proposal": "observe",
            "reason": "Temiz trafik"
        }
    }

    with patch.object(loop, "_call_ollama", side_effect=[step1_response, step2_response]):
        decision, steps, tools = loop.run("Test durumu")

        assert decision["threat_type"] == "NORMAL"
        assert decision["is_threat"] is False
        assert len(steps) == 2
        assert steps[0].action == "dummy_read"
        assert steps[0].thought == step1_response["thought"]
        assert steps[1].action == "final_decision"
        assert len(tools) == 1
        assert tools[0].tool_name == "dummy_read"


def test_agent_loop_handles_invalid_tool_name(mock_tools):
    """
    Geçersiz araç adı üretildiğinde kod geri bildirim verir ve ajan düzeltir.
    """
    loop = AgentLoop(
        agent_name="TEST_AGENT",
        system_prompt="Test Prompt",
        tools=mock_tools,
        max_steps=4
    )

    invalid_step = {
        "thought": "Var olmayan bir araç çağırmaya çalışıyorum.",
        "action": "unknown_tool_xyz",
        "action_input": {}
    }
    correction_step = {
        "thought": "Hatamı düzelttim, nihai karara geçiyorum.",
        "action": "final_decision",
        "action_input": {
            "threat_type": "NORMAL",
            "is_threat": False,
            "proposal": "observe",
            "reason": "Düzeltildi"
        }
    }

    with patch.object(loop, "_call_ollama", side_effect=[invalid_step, correction_step]):
        decision, steps, tools = loop.run("Test durumu")

        assert len(steps) == 2
        assert "Geçersiz araç 'unknown_tool_xyz'" in str(steps[0].observation)
        assert steps[1].action == "final_decision"
        assert decision["is_threat"] is False


def test_agent_loop_max_steps_fallback(mock_tools):
    """
    Adım sınırına (max_steps) ulaşıldığında güvenli sonuç 'observe' olmalıdır.
    """
    loop = AgentLoop(
        agent_name="TEST_AGENT",
        system_prompt="Test Prompt",
        tools=mock_tools,
        max_steps=2
    )

    recurring_step = {
        "thought": "Sürekli araç çağırıyorum.",
        "action": "dummy_read",
        "action_input": {"ip": "1.2.3.4"}
    }

    with patch.object(loop, "_call_ollama", side_effect=[recurring_step, recurring_step, recurring_step]):
        decision, steps, tools = loop.run("Test durumu")

        assert decision["proposal"] == "observe"
        assert "sınırına" in decision["reason"]
        assert len(steps) == 3  # 2 step + 1 fallback record


def test_agent_loop_timeout_fallback(mock_tools):
    """
    LLM zaman aşımı veya bağlantı hatasında güvenli sonuç 'observe' olmalıdır.
    """
    loop = AgentLoop(
        agent_name="TEST_AGENT",
        system_prompt="Test Prompt",
        tools=mock_tools,
        max_steps=3
    )

    with patch.object(loop, "_call_ollama", return_value=None):
        decision, steps, tools = loop.run("Test durumu")

        assert decision["proposal"] == "observe"
        assert "zaman aşımı" in decision["reason"]
        assert len(steps) == 1


def test_veto_revision_negotiation_turn_two():
    """
    Müfettiş veto ederse gerekçe Analist'e observation olarak döner ve Analist yeniden düşünür (Max 2 tur).
    """
    responder = ResponderAgent()
    mock_diag = DiagnosticianAgent()

    initial_indictment = IndictmentReport(
        is_threat=True,
        threat_type="DOS",
        confidence=0.85,
        target_ip="172.18.0.8",
        candidate_action="block_at_gateway",
        thought_process="Aşırı trafik tespit edildi."
    )

    # Tur 1'de Müfettiş VETO eder
    veto_verification = VerificationReport(
        verdict="VETOED",
        approved_action="observe",
        target="172.18.0.8",
        allowlist_passed=True,
        verifier_thought="Deliller yetersiz, hata oranı sıfır.",
        veto_reason="Deliller yetersiz, hata oranı sıfır."
    )

    # Tur 2'de Analist revize eder (rate_limit teklif eder)
    revised_indictment = IndictmentReport(
        is_threat=True,
        threat_type="DOS",
        confidence=0.75,
        target_ip="172.18.0.8",
        candidate_action="rate_limit",
        thought_process="Müfettiş gerekçesi haklı; block yerine rate_limit öneriyorum.",
        revision_turn=2
    )

    # Tur 2'de Müfettiş revize edilen teklifi onaylar
    revised_approved_verification = VerificationReport(
        verdict="APPROVED",
        approved_action="rate_limit",
        target="172.18.0.8",
        allowlist_passed=True,
        verifier_thought="Hız sınırlaması uygun görüldü."
    )

    with patch.object(responder.verifier, "audit", side_effect=[veto_verification, revised_approved_verification]):
        with patch.object(mock_diag, "analyze_revision", return_value=revised_indictment) as mock_rev:
            proposals, final_verification = responder.plan(
                initial_indictment,
                current_window=None,
                traffic_summary=None,
                diagnostician=mock_diag
            )

            mock_rev.assert_called_once()
            assert final_verification.verdict == "APPROVED"
            assert len(proposals) == 1
            assert proposals[0].action_type == "rate_limit"
            assert proposals[0].approved_by_guardrails is True
            assert "Revizyon Onaylandı" in proposals[0].reason


def test_veto_revision_max_two_turns_disagreement_fallback():
    """
    2 tur sonunda Analist ve Müfettiş anlaşamazsa sonuç güvenli 'observe' olmalıdır.
    """
    responder = ResponderAgent()
    mock_diag = DiagnosticianAgent()

    initial_indictment = IndictmentReport(
        is_threat=True,
        threat_type="BRUTEFORCE",
        confidence=0.90,
        target_ip="172.18.0.9",
        candidate_action="block_at_gateway"
    )

    veto_verification = VerificationReport(
        verdict="VETOED",
        approved_action="observe",
        target="172.18.0.9",
        allowlist_passed=True,
        verifier_thought="Veto 1: Delil yetersiz."
    )

    revised_indictment = IndictmentReport(
        is_threat=True,
        threat_type="BRUTEFORCE",
        confidence=0.88,
        target_ip="172.18.0.9",
        candidate_action="block_at_gateway",
        revision_turn=2
    )

    second_veto = VerificationReport(
        verdict="VETOED",
        approved_action="observe",
        target="172.18.0.9",
        allowlist_passed=True,
        verifier_thought="Veto 2: İkna edici bulunmadı."
    )

    with patch.object(responder.verifier, "audit", side_effect=[veto_verification, second_veto]):
        with patch.object(mock_diag, "analyze_revision", return_value=revised_indictment):
            proposals, final_verification = responder.plan(
                initial_indictment,
                diagnostician=mock_diag
            )

            assert final_verification.verdict == "VETOED"
            assert len(proposals) == 1
            assert proposals[0].action_type == "observe"
            assert "uzlaşılamadı" in proposals[0].reason


def test_red_line_rejection_audit_and_feedback():
    """
    Kırmızı çizgi reddi (allowlist IP'si) durumunda kod seviyesinde engelleme reddedilmeli
    ve system_state.red_line_rejections listesine kaydedilmelidir.
    """
    verifier = VerifierAgent()
    indictment = IndictmentReport(
        is_threat=True,
        threat_type="DOS",
        confidence=0.99,
        target_ip="gateway",
        candidate_action="block_at_gateway"
    )

    report = verifier.audit(indictment)
    assert report.verdict == "VETOED"
    assert report.is_red_line_rejection is True
    assert "KIRMIZI ÇİZGİ ENGELİ" in report.red_line_reason


def test_traffic_summary_generation():
    """
    system_state.get_traffic_summary() son karardan bu yana pencereleri doğru özetlemelidir.
    """
    state = SystemState()
    w1 = WindowStats(
        timestamp=100.0,
        window_start="2026-10-22T10:00:00",
        window_duration_seconds=3,
        total_requests=30,
        req_per_sec=10.0,
        unique_ips=2,
        error_rate=0.1,
        auth_fail_rate=0.0,
        top_ips=[IPStats(ip="192.168.1.1", req_count=20), IPStats(ip="192.168.1.2", req_count=10)],
        endpoints={"/api/login": 10, "/api/items": 20}
    )
    w2 = WindowStats(
        timestamp=103.0,
        window_start="2026-10-22T10:00:03",
        window_duration_seconds=3,
        total_requests=60,
        req_per_sec=20.0,
        unique_ips=2,
        error_rate=0.2,
        auth_fail_rate=0.1,
        top_ips=[IPStats(ip="192.168.1.1", req_count=50), IPStats(ip="192.168.1.2", req_count=10)],
        endpoints={"/api/login": 30, "/api/items": 30}
    )

    state.add_window(w1)
    state.add_window(w2)

    summary = state.get_traffic_summary(since_timestamp=99.0)
    assert summary["total_requests"] == 90
    assert summary["peak_rps"] == 20.0
    assert summary["window_count"] == 2
    assert len(summary["top_ips"]) == 2
    assert summary["top_ips"][0]["ip"] == "192.168.1.1"
    assert summary["top_ips"][0]["req_count"] == 70
    assert summary["top_ips"][0]["share_pct"] == 77.8
    assert "service_health" in summary
    assert summary["service_health"]["gateway"] is True


def test_forced_final_decision_on_final_step(mock_tools):
    """
    Son adımda (step_count == max_steps) GBNF şeması 'action' enum'ını kesinlikle
    sadece ['final_decision'] olarak kısıtlamalı ve model kendi sentezini üretmelidir.
    """
    loop = AgentLoop(
        agent_name="TEST_AGENT",
        system_prompt="Test Prompt",
        tools=mock_tools,
        max_steps=2
    )

    captured_schemas = []

    def fake_call_ollama(messages, schema=None):
        captured_schemas.append(schema)
        if len(captured_schemas) == 1:
            return {
                "thought": "İlk adımda IP'yi incelemek istiyorum.",
                "action": "dummy_read",
                "action_input": {"ip": "1.2.3.4"}
            }
        else:
            return {
                "thought": "Son adımda tüm delilleri sentezleyerek DoS kararı veriyorum.",
                "action": "final_decision",
                "action_input": {
                    "threat_type": "DOS",
                    "is_threat": True,
                    "target_ip": "1.2.3.4",
                    "proposal": "block_at_gateway",
                    "reason": "Toplanan delillere göre DoS saldırısı kanıtlandı."
                }
            }

    with patch.object(loop, "_call_ollama", side_effect=fake_call_ollama):
        decision, steps, tools = loop.run("Test DoS vakası")

        assert len(captured_schemas) == 2
        # Adım 1: normal şemada tüm araçlar + final_decision
        assert "dummy_read" in captured_schemas[0]["properties"]["action"]["enum"]
        # Adım 2 (Son Adım): zorunlu final_decision şeması
        assert captured_schemas[1]["properties"]["action"]["enum"] == ["final_decision"]

        # Karar güvenli fallback yerine modelin kendi sentezi olmalı
        assert decision["threat_type"] == "DOS"
        assert decision["is_threat"] is True
        assert decision["target_ip"] == "1.2.3.4"
        assert len(steps) == 2
        assert steps[1].action == "final_decision"


def test_duplicate_tool_warning_suppresses_execution(mock_tools):
    """
    Ajan aynı aracı aynı parametrelerle ikinci kez çağırırsa,
    araç tekrar çalıştırılmamalı ve 'Bu sonucu zaten aldın' uyarısı dönmelidir.
    """
    call_counts = {"dummy_read": 0}

    def counting_dummy_read(ip: str = "127.0.0.1") -> ToolCallRecord:
        call_counts["dummy_read"] += 1
        return ToolCallRecord(
            tool_name="dummy_read",
            arguments={"ip": ip},
            output={"inspected_ip": ip, "status": "clean"},
            duration_ms=1.0
        )

    tools = {
        "dummy_read": AgentTool(
            name="dummy_read",
            description="Sayım yapan test aracı",
            parameters={"type": "object", "properties": {"ip": {"type": "string"}}},
            tool_type="read",
            func=counting_dummy_read
        )
    }

    loop = AgentLoop(
        agent_name="TEST_AGENT",
        system_prompt="Test Prompt",
        tools=tools,
        max_steps=4
    )

    step1 = {
        "thought": "İlk çağrı.",
        "action": "dummy_read",
        "action_input": {"ip": "10.0.0.1"}
    }
    step2 = {
        "thought": "Hatalı olarak aynı aracı aynı parametreyle tekrar çağırıyorum.",
        "action": "dummy_read",
        "action_input": {"ip": "10.0.0.1"}
    }
    step3 = {
        "thought": "Uyarıyı aldım, nihai karara geçiyorum.",
        "action": "final_decision",
        "action_input": {
            "threat_type": "NORMAL",
            "is_threat": False,
            "proposal": "observe",
            "reason": "Temiz trafik"
        }
    }

    with patch.object(loop, "_call_ollama", side_effect=[step1, step2, step3]):
        decision, steps, tool_records = loop.run("Test durumu")

        # dummy_read fonksiyonu yalnızca 1 kez çalışmış olmalıdır!
        assert call_counts["dummy_read"] == 1

        # İkinci adım gözleminde mükerrer araç uyarısı yer almalıdır
        assert len(steps) == 3
        second_obs = steps[1].observation
        assert isinstance(second_obs, dict)
        assert "Bu sonucu zaten aldın" in second_obs.get("warning", "")

        assert decision["threat_type"] == "NORMAL"


def test_remaining_steps_in_observation_prompt(mock_tools):
    """
    Her araç gözleminde kalan adım sayısı ([Kalan adım hakkın: N]) modele bildirilmelidir.
    """
    loop = AgentLoop(
        agent_name="TEST_AGENT",
        system_prompt="Test Prompt",
        tools=mock_tools,
        max_steps=3
    )

    observed_messages = []

    def mock_ollama(messages, schema=None):
        observed_messages.append(list(messages))
        if len(observed_messages) == 1:
            return {
                "thought": "İlk adımı çalıştır.",
                "action": "dummy_read",
                "action_input": {"ip": "1.1.1.1"}
            }
        else:
            return {
                "thought": "Kalan adım uyarısını gördüm, bitiriyorum.",
                "action": "final_decision",
                "action_input": {
                    "threat_type": "NORMAL",
                    "is_threat": False,
                    "proposal": "observe",
                    "reason": "Tamamlandı"
                }
            }

    with patch.object(loop, "_call_ollama", side_effect=mock_ollama):
        loop.run("Test kalan adım")

        assert len(observed_messages) == 2
        # İkinci çağrıdaki kullanıcı mesajında kalan adım bildirimi olmalı
        last_user_msg = observed_messages[1][-1]["content"]
        assert "[Kalan adım hakkın: 2]" in last_user_msg


def test_diagnostician_preserves_llm_decision():
    """
    DiagnosticianAgent, LLM kararını yapay post-hoc kurallarla ezmeden korumalıdır.
    """
    diag = DiagnosticianAgent()

    routine_summary = {
        "total_requests": 12,
        "avg_rps": 4.0,
        "peak_rps": 5.0,
        "avg_error_rate": 0.0,
        "avg_auth_fail_rate": 0.0,
        "unique_ips_count": 6,
        "top_ips": [{"ip": "192.168.1.10", "req_count": 3, "share_pct": 25.0}],
        "top_endpoints": {"/api/items": 12},
        "service_health": {"gateway": True}
    }

    normal_decision = {
        "threat_type": "NORMAL",
        "is_threat": False,
        "confidence": 0.95,
        "target_ip": "",
        "candidate_action": "observe",
        "reason": "Olağan meşru müşteri trafiği."
    }

    with patch.object(diag.agent_loop, "run", return_value=(normal_decision, [], [])):
        report = diag.analyze(traffic_summary=routine_summary)
        assert report.threat_type == "NORMAL"
        assert report.is_threat is False
        assert report.candidate_action == "observe"


def test_format_telemetry_table_renders_markdown_matrix():
    from agents.behavior import format_telemetry_table
    snap = {
        "172.18.0.2": {
            "n": 25,
            "n_401": 20,
            "n_404": 0,
            "n_err": 20,
            "peak_5s": 18,
            "avg_bytes": 196.0,
            "all_req_cv": 0.25,
            "paths": ["/auth/login"],
            "beacon": None
        },
        "198.51.100.105": {
            "n": 10,
            "n_401": 0,
            "n_404": 0,
            "n_err": 0,
            "peak_5s": 3,
            "avg_bytes": 4200.0,
            "all_req_cv": None,
            "paths": ["/orders"],
            "beacon": None
        }
    }
    table_md = format_telemetry_table(snap, total_rps=1.2, baseline_rps=1.0)
    assert "| İstemci IP |" in table_md
    assert "Pay %" in table_md
    assert "Trafik Göstergeleri" in table_md
    assert "| `172.18.0.2` | 25 | %71.4 | 5 | 20 | 0 | 18 | 196 B |" in table_md
    assert "/auth/login" in table_md
    assert "| `198.51.100.105` | 10 | %28.6 | 10 | 0 | 0 |" in table_md


def test_gemini_client_schema_adapter_and_budget(tmp_path):
    from agents.gemini_client import GeminiClient, QuotaExceededError
    usage_file = str(tmp_path / "gemini_usage.json")
    client = GeminiClient(
        api_key="test_key",
        model="gemini-3.5-flash",
        min_interval=0.01,
        daily_budget=2,
        usage_file=usage_file
    )
    raw_schema = {
        "type": "object",
        "properties": {
            "thought": {"type": "string", "maxLength": 280},
            "action": {"type": "string", "enum": ["final_decision"]}
        },
        "required": ["thought", "action"]
    }
    adapted = client._adapt_schema(raw_schema)
    assert adapted["type"] == "object"
    assert "maxLength" not in adapted["properties"]["thought"]
    assert adapted["properties"]["action"]["enum"] == ["final_decision"]

    # Usage tracking
    client._record_usage(increment_req=1)
    client._record_usage(increment_req=1)
    with pytest.raises(QuotaExceededError):
        client._check_budget()


def test_missing_decision_fields_produces_error_state_not_normal(mock_tools):
    """
    Sessiz sahte-karar fallback'lerinin kaldırıldığını doğrular:
    Model final_decision seçip alanları eksik bırakırsa ve katı karar adımı da başarısız olursa,
    karar sessizce 'NORMAL' yapılmamalı, açıkça 'ERROR' olarak işaretlenmeli ve eylem 'observe' kalmalıdır.
    """
    loop = AgentLoop(
        agent_name="ANALİST",
        system_prompt="Test Prompt",
        tools=mock_tools,
        decision_schema={
            "type": "object",
            "properties": {"threat_type": {"type": "string"}},
            "required": ["threat_type"]
        }
    )

    empty_decision_step = {
        "thought": "Bir şeyler ters gitti, karar veriyorum.",
        "action": "final_decision",
        "action_input": {}
    }

    # Model hem ilk adımda boş action_input dönüyor, hem de katı karar şeması adımında None dönüyor
    with patch.object(loop, "_call_ollama", side_effect=[empty_decision_step, None]):
        decision, steps, tools = loop.run("Test durumu")

        assert decision["threat_type"] == "ERROR", "Eksik karar alanları sessizce NORMAL yapılmamalı, ERROR olmalıdır!"
        assert decision["is_fallback"] is True
        assert decision["proposal"] == "observe"
        assert decision["candidate_action"] == "observe"


def test_verifier_handles_analyst_error_state():
    """
    Analist raporunda threat_type='ERROR' ise, Verifier bunu sessizce APPROVED yapmamalı,
    açıkça 'ERROR' hükmü vermeli ve eylem 'observe' olarak kalmalıdır.
    """
    verifier = VerifierAgent()
    error_indictment = IndictmentReport(
        is_threat=False,
        threat_type="ERROR",
        confidence=0.0,
        target_ip="",
        candidate_action="observe",
        error="LLM zaman aşımı oluştu.",
        is_fallback=True,
        fallback_type="LLM_ERROR"
    )

    verif_report = verifier.audit(indictment=error_indictment)
    assert verif_report.verdict == "ERROR", "Analist ERROR iken Verifier sessizce APPROVED dönmemelidir!"
    assert verif_report.approved_action == "observe"
    assert verif_report.is_fallback is True




