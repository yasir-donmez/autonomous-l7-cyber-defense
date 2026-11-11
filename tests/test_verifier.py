import pytest
from agents.verifier import VerifierAgent
from agents.models import WindowStats, IndictmentReport, IPStats
from agents.config import ALLOWLIST


@pytest.fixture
def verifier():
    return VerifierAgent()


def test_verifier_vetoes_flash_crowd(verifier):
    """Meşru müşteri izdihamı (Flash Crowd) durumunda engelleme veto edilmeli."""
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
    assert result.guardrail_checks.get("status") == "FLASH_CROWD_VETO" or result.guardrail_checks.get("flash_crowd_filter", {}).get("passed") is False


def test_verifier_protects_allowlist(verifier):
    """Korumalı altyapı bileşenleri (auth-service, gateway vb.) suçlansa dahi kesinlikle VETO edilmeli."""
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
    assert result.is_red_line_rejection is True


def test_verifier_normal_traffic(verifier):
    """Sakin meşru trafikte onaylanmış observe kararı çıkmalı."""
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


def test_verifier_protects_localhost_and_internal(verifier):
    """127.0.0.1 ve localhost suçlandığında kırmızı çizgi koruması işlemeli."""
    indictment = IndictmentReport(
        is_threat=True,
        threat_type="DOS",
        confidence=0.95,
        target_ip="127.0.0.1",
        candidate_action="block_at_gateway"
    )
    result = verifier.audit(indictment)
    assert result.verdict == "VETOED"
    assert result.is_red_line_rejection is True
    assert result.allowlist_passed is False


def test_verifier_protects_simulation_traffic(verifier):
    """Simülasyon test istemcileri suçlansa dahi allowlist korumalı olmalı."""
    for target in ["cyber-simulation-v2", "simulation"]:
        indictment = IndictmentReport(
            is_threat=True,
            threat_type="BRUTEFORCE",
            confidence=0.95,
            target_ip=target,
            candidate_action="block_at_gateway"
        )
        result = verifier.audit(indictment)
        assert result.verdict == "VETOED"
        assert result.allowlist_passed is False


def test_verifier_neural_confidence_gate(verifier):
    """Nöral güven eşikleri: <0.65 -> observe, 0.65-0.82 -> rate_limit, >=0.82 -> APPROVED."""
    attacker_ip = "192.0.2.15"

    # Düşük güven (<0.65) -> observe
    low_ind = IndictmentReport(is_threat=True, threat_type="DOS", confidence=0.55, target_ip=attacker_ip, candidate_action="block_at_gateway")
    res_low = verifier.audit(low_ind)
    assert res_low.verdict == "DOWNGRADED"
    assert res_low.approved_action == "observe"

    # Orta güven (0.65 - 0.82) -> rate_limit
    mid_ind = IndictmentReport(is_threat=True, threat_type="DOS", confidence=0.75, target_ip=attacker_ip, candidate_action="block_at_gateway")
    res_mid = verifier.audit(mid_ind)
    assert res_mid.verdict == "DOWNGRADED"
    assert res_mid.approved_action == "rate_limit"

    # Yüksek güven (>=0.82) -> APPROVED
    high_ind = IndictmentReport(is_threat=True, threat_type="DOS", confidence=0.95, target_ip=attacker_ip, candidate_action="block_at_gateway")
    res_high = verifier.audit(high_ind)
    assert res_high.verdict == "APPROVED"
    assert res_high.approved_action == "block_at_gateway"
