import pytest
from unittest.mock import patch
from agents.diagnostician import DiagnosticianAgent
from agents.models import WindowStats

@pytest.fixture
def diagnostician():
    return DiagnosticianAgent()

def test_heuristic_fallback_flash_crowd(diagnostician):
    w = WindowStats(
        timestamp=100.0,
        window_start="2026-10-21T12:00:00",
        window_duration_seconds=3,
        total_requests=90,
        req_per_sec=30.0,
        unique_ips=10,
        max_req_per_ip=9,
        error_rate=0.0,
        auth_fail_rate=0.0
    )
    report = diagnostician._heuristic_fallback(w, "198.51.100.10", [])
    assert report.is_threat is False
    assert report.threat_type == "FLASH_CROWD"
    assert report.candidate_action == "observe"

def test_heuristic_fallback_scanning(diagnostician):
    w = WindowStats(
        timestamp=100.0,
        window_start="2026-10-21T12:00:00",
        window_duration_seconds=3,
        total_requests=25,
        req_per_sec=8.3,
        unique_ips=1,
        max_req_per_ip=25,
        error_rate=0.8,
        auth_fail_rate=0.0,
        unique_endpoints=6
    )
    report = diagnostician._heuristic_fallback(w, "172.18.0.8", [])
    assert report.is_threat is True
    assert report.threat_type == "SCANNING"
    assert report.candidate_action == "block_at_gateway"

def test_heuristic_fallback_bruteforce(diagnostician):
    w = WindowStats(
        timestamp=100.0,
        window_start="2026-10-21T12:00:00",
        window_duration_seconds=3,
        total_requests=15,
        req_per_sec=5.0,
        unique_ips=1,
        max_req_per_ip=15,
        error_rate=0.6,
        auth_fail_rate=0.6,
        unique_endpoints=1
    )
    report = diagnostician._heuristic_fallback(w, "172.18.0.8", [])
    assert report.is_threat is True
    assert report.threat_type == "BRUTEFORCE"
    assert report.candidate_action == "block_at_gateway"

def test_heuristic_fallback_dos(diagnostician):
    w = WindowStats(
        timestamp=100.0,
        window_start="2026-10-21T12:00:00",
        window_duration_seconds=3,
        total_requests=60,
        req_per_sec=20.0,
        unique_ips=1,
        max_req_per_ip=60,
        error_rate=0.0,
        auth_fail_rate=0.0,
        unique_endpoints=1
    )
    report = diagnostician._heuristic_fallback(w, "172.18.0.8", [])
    assert report.is_threat is True
    assert report.threat_type == "DOS"
    assert report.candidate_action == "block_at_gateway"

def test_heuristic_fallback_normal(diagnostician):
    w = WindowStats(
        timestamp=100.0,
        window_start="2026-10-21T12:00:00",
        window_duration_seconds=3,
        total_requests=8,
        req_per_sec=2.6,
        unique_ips=3,
        max_req_per_ip=3,
        error_rate=0.0,
        auth_fail_rate=0.0,
        unique_endpoints=2
    )
    report = diagnostician._heuristic_fallback(w, "192.168.1.5", [])
    assert report.is_threat is False
    assert report.threat_type == "NORMAL"

def test_analyze_normal_traffic_invokes_llm_and_produces_react_report(diagnostician):
    w = WindowStats(
        timestamp=100.0,
        window_start="2026-10-21T12:00:00",
        window_duration_seconds=3,
        total_requests=8,
        req_per_sec=2.6,
        unique_ips=3,
        max_req_per_ip=3,
        error_rate=0.0,
        auth_fail_rate=0.0,
        unique_endpoints=2
    )
    mock_response = {
        "pre_tool_thought": "Trafik göstergeleri olağan sınırlar dahilinde seyrediyor.",
        "post_tool_thought": "Kullanıcı istekleri meşru ve sağlıklı; müdahale gerekmiyor.",
        "thought_process": "Sistem normal parametrelerde çalışıyor.",
        "threat_type": "NORMAL",
        "is_threat": False,
        "confidence": 0.98,
        "target_ip": "",
        "candidate_action": "observe",
        "forensic_evidence": "Rutin temiz kullanıcı trafiği doğrulandı"
    }
    # Normal trafikte de LLM çağrılmalı ve ReAct adımlarını üretmeli
    with patch.object(diagnostician, "_call_ollama", return_value=mock_response) as mock_ollama:
        report = diagnostician.analyze(w)
        mock_ollama.assert_called_once()
        assert report.is_threat is False
        assert report.threat_type == "NORMAL"
        assert report.candidate_action == "observe"
        assert "olağan" in report.pre_tool_thought
        assert "meşru" in report.post_tool_thought


