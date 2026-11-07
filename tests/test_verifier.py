import pytest
from unittest.mock import patch
from agents.verifier import VerifierAgent
from agents.models import WindowStats, IndictmentReport, IPStats

@pytest.fixture
def verifier():
    return VerifierAgent()

def test_verifier_vetoes_flash_crowd(verifier):
    current_window = WindowStats(
        timestamp=100.0,
        window_start="2026-10-21T12:00:00",
        window_duration_seconds=3,
        total_requests=90,
        req_per_sec=30.0,
        unique_ips=15,
        max_req_per_ip=6,
        error_rate=0.0,
        auth_fail_rate=0.0,
        unique_endpoints=2,
        top_ips=[IPStats(ip=f"198.51.100.{i}", req_count=6) for i in range(10)]
    )
    indictment = IndictmentReport(
        is_threat=True,
        threat_type="DOS",
        confidence=0.85,
        target_ip="198.51.100.1",
        candidate_action="block_at_gateway"
    )

    result = verifier.audit(indictment, current_window)
    assert result.verdict == "VETOED"
    assert result.approved_action == "observe"

def test_verifier_protects_allowlist(verifier):
    current_window = WindowStats(
        timestamp=100.0,
        window_start="2026-10-21T12:00:00",
        window_duration_seconds=3,
        total_requests=50,
        req_per_sec=16.6,
        unique_ips=1,
        max_req_per_ip=50,
        error_rate=0.4,
        auth_fail_rate=0.0
    )
    # Analist yanlışlıkla gateway veya order-service'i suçlasa bile
    indictment = IndictmentReport(
        is_threat=True,
        threat_type="DOS",
        confidence=0.99,
        target_ip="auth-service",
        candidate_action="block_at_gateway"
    )

    result = verifier.audit(indictment, current_window)
    assert result.verdict == "VETOED"
    assert result.allowlist_passed is False

def test_verifier_normal_traffic(verifier):
    current_window = WindowStats(
        timestamp=100.0,
        window_start="2026-10-21T12:00:00",
        window_duration_seconds=3,
        total_requests=10,
        req_per_sec=3.3,
        unique_ips=3,
        max_req_per_ip=4,
        error_rate=0.0,
        auth_fail_rate=0.0
    )
    indictment = IndictmentReport(
        is_threat=False,
        threat_type="NORMAL",
        confidence=1.0,
        target_ip="",
        candidate_action="observe"
    )

    result = verifier.audit(indictment, current_window)
    assert result.verdict == "APPROVED"
    assert result.approved_action == "observe"

def test_verifier_vetoes_when_can_safely_block_false(verifier):
    current_window = WindowStats(
        timestamp=100.0,
        window_start="2026-10-21T12:00:00",
        window_duration_seconds=3,
        total_requests=25,
        req_per_sec=8.3,
        unique_ips=1,
        max_req_per_ip=25,
        error_rate=0.8,
        auth_fail_rate=0.8
    )
    indictment = IndictmentReport(
        is_threat=True,
        threat_type="BRUTEFORCE",
        confidence=0.99,
        target_ip="192.168.1.50",
        candidate_action="block_at_gateway"
    )

    # LLM APPROVED dönse bile can_safely_block: False olduğunda karar kesinlikle VETOED olmalı
    mock_llm_response = {
        "verdict": "APPROVED",
        "approved_action": "block_at_gateway",
        "can_safely_block": False,
        "verifier_thought": "Test",
        "post_tool_thought": "Test post"
    }

    with patch.object(verifier, "_call_ollama", return_value=mock_llm_response):
        result = verifier.audit(indictment, current_window)
        assert result.verdict == "VETOED"
        assert result.approved_action == "observe"
        assert result.allowlist_passed is False

def test_verifier_vetoes_locust_internal_traffic(verifier):
    current_window = WindowStats(
        timestamp=100.0,
        window_start="2026-10-21T12:00:00",
        window_duration_seconds=3,
        total_requests=30,
        req_per_sec=10.0,
        unique_ips=1,
        max_req_per_ip=30,
        error_rate=0.5,
        auth_fail_rate=0.5
    )
    for target in ["locust", "locust-traffic"]:
        indictment = IndictmentReport(
            is_threat=True,
            threat_type="BRUTEFORCE",
            confidence=0.95,
            target_ip=target,
            candidate_action="block_at_gateway"
        )
        result = verifier.audit(indictment, current_window)
        assert result.verdict == "VETOED"
        assert result.approved_action == "observe"
        assert result.allowlist_passed is False
