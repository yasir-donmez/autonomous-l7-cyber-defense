import os
import tempfile
import pytest
from unittest.mock import patch
from agents.executor import Executor
from agents.state import system_state
from agents.models import ActionProposal

@pytest.fixture
def temp_executor():
    with tempfile.TemporaryDirectory() as tmpdir:
        blocklist = os.path.join(tmpdir, "blocklist.conf")
        ratelimit = os.path.join(tmpdir, "ratelimit.conf")
        exec_obj = Executor(blocklist_path=blocklist, ratelimit_path=ratelimit)
        yield exec_obj, blocklist, ratelimit

def test_block_ip_validation(temp_executor):
    executor, blocklist, _ = temp_executor

    # Geçersiz IP adresleri reddedilmeli
    assert executor.block_ip("invalid-ip", 30, "test") is False
    assert executor.block_ip("999.999.999.999", 30, "test") is False
    assert executor.block_ip("", 30, "test") is False
    assert not os.path.exists(blocklist) or os.path.getsize(blocklist) == 0

    # Geçerli IP adresi kabul edilmeli ve mükerrer blokta TTL hatasız güncellenmeli
    with patch.object(executor, "_reload_nginx", return_value=True):
        assert executor.block_ip("192.168.1.100", 30, "test") is True
        assert executor.block_ip("192.168.1.100", 60, "refresh") is True
        with open(blocklist, "r") as f:
            content = f.read()
        assert "deny 192.168.1.100;" in content
        assert "192.168.1.100" in system_state.active_quarantines

def test_sync_quarantines_from_blocklist():
    with tempfile.TemporaryDirectory() as tmpdir:
        blocklist = os.path.join(tmpdir, "blocklist.conf")
        ratelimit = os.path.join(tmpdir, "ratelimit.conf")

        # Önceden dosyaya yazılmış IP'ler
        with open(blocklist, "w") as f:
            f.write("# comment\ndeny 10.0.0.5;\ndeny 10.0.0.6;\ndeny invalid-ip;\n")

        executor = Executor(blocklist_path=blocklist, ratelimit_path=ratelimit)
        executor.sync_quarantines_from_blocklist(default_ttl=45)

        assert "10.0.0.5" in system_state.active_quarantines
        assert "10.0.0.6" in system_state.active_quarantines
        assert "invalid-ip" not in system_state.active_quarantines

def test_rate_limit_ip_and_release(temp_executor):
    executor, _, ratelimit = temp_executor

    # Geçersiz IP
    assert executor.rate_limit_ip("invalid_ip", 30, "test") is False

    # Geçerli IP
    with patch.object(executor, "_reload_nginx", return_value=True):
        assert executor.rate_limit_ip("172.20.0.45", 30, "test") is True
        with open(ratelimit, "r") as f:
            content = f.read()
        assert "172.20.0.45 1;" in content
        assert "172.20.0.45" in system_state.active_rate_limits

        # Release
        assert executor.release_rate_limit("172.20.0.45") is True
        with open(ratelimit, "r") as f:
            new_content = f.read()
        assert "172.20.0.45 1;" not in new_content

def test_isolate_container_guardrail_allowlist(temp_executor):
    executor, _, _ = temp_executor

    # Allowlist'teki korumalı servisler asla izole edilemez
    for protected_service in ["gateway", "auth-service", "order-service", "payment-service"]:
        assert executor.isolate_container(protected_service) is False

    # Allowlist'te olmayan harici bir servis izole edilebilir
    with patch("agents.executor.docker_client", None):
        # Docker olmadığında mock olarak izin verilir
        assert executor.isolate_container("malicious-bot-container") is True

def test_reload_nginx_when_docker_none(temp_executor):
    executor, _, _ = temp_executor
    with patch("agents.executor.docker_client", None):
        # docker_client None iken False dönmeli ve hata loglamalı
        result = executor._reload_nginx()
        assert result is False

def test_execute_proposals_captures_error(temp_executor):
    executor, _, _ = temp_executor
    with patch("agents.executor.docker_client", None):
        proposals = [
            ActionProposal(
                action_type="block_at_gateway",
                target="invalid-ip",
                approved_by_guardrails=True
            )
        ]
        res = executor.execute_proposals(proposals)
        assert res["success"] is False
        assert len(res["errors"]) > 0

def test_block_ip_allowlist_protection(temp_executor):
    executor, blocklist, ratelimit = temp_executor
    # Korumalı 127.0.0.1 engellenemez veya hız sınırlanamaz
    assert executor.block_ip("127.0.0.1", 30, "test") is False
    assert executor.rate_limit_ip("127.0.0.1", 30, "test") is False
    assert not os.path.exists(blocklist) or os.path.getsize(blocklist) == 0
