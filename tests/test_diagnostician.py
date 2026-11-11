import time
import random
import secrets
import pytest
from agents.diagnostician import DiagnosticianAgent
from agents.observer import ObserverAgent
from agents.state import system_state
from agents.config import SEQ_LEN


def make_raw_log(ip: str, uri: str, method: str = "GET", status: int = 200, bytes_sent: int = 512, req_time: float = 0.02, t: float = None) -> dict:
    if t is None:
        t = time.time()
    return {
        "remote_addr": ip,
        "request_uri": uri,
        "request_method": method,
        "status": status,
        "bytes_sent": bytes_sent,
        "request_time": str(req_time),
        "msec": f"{t:.3f}",
        "time_local": "2026-11-07T11:30:00Z",
        "http_user_agent": "Mozilla/5.0 TestEngine/1.0"
    }


@pytest.fixture
def diagnostician():
    return DiagnosticianAgent()


@pytest.fixture
def observer():
    obs = ObserverAgent(log_path="")
    obs.reset()
    system_state.reset_for_test()
    return obs


def test_diagnostician_zero_traffic(diagnostician, observer):
    """Hiç trafik olmadığında kararlı NORMAL durumu dönmeli."""
    w = observer.process_window([], elapsed_seconds=3.0)
    report = diagnostician.analyze(w)
    assert report.is_threat is False
    assert report.threat_type == "NORMAL"
    assert report.candidate_action == "observe"
    assert len(report.class_probabilities) == 6
    assert len(report.attention_weights) == SEQ_LEN


def test_diagnostician_normal_traffic(diagnostician, observer):
    """Olağan meşru kullanıcı trafiği CyberHybridNet tarafından NORMAL olarak sınıflandırılmalı."""
    now = time.time()
    logs = [
        make_raw_log("192.168.1.101", "/orders", "GET", 200, bytes_sent=450, req_time=0.015, t=now - 2.0 + (i * 0.12))
        for i in range(15)
    ]
    logs.extend([
        make_raw_log("192.168.1.102", "/health", "GET", 200, bytes_sent=120, req_time=0.005, t=now - 2.0 + (i * 0.12))
        for i in range(15)
    ])
    w = observer.process_window(logs, elapsed_seconds=3.0)
    report = diagnostician.analyze(w)
    assert report.is_threat is False
    assert report.threat_type in ["NORMAL", "FLASH_CROWD"]
    assert report.candidate_action == "observe"
    assert report.inference_latency_ms >= 0.0


def test_diagnostician_dos_attack(diagnostician, observer):
    """Tek bir IP'den gelen yüksek hacimli dalgalı DoS trafiği CyberHybridNet tarafından DOS olarak teşhis edilmeli."""
    now = time.time()
    dos_ip = "203.0.113.88"
    logs_dos = []
    cur_t = now - 2.85
    for i in range(70):
        cur_t += random.uniform(0.015, 0.040)
        cb = f"{secrets.token_hex(8)}!${random.randint(1000, 9999)}"
        cb_uri = f"/orders?_cb={cb}&v={i}"
        status = random.choices([200, 403, 500], weights=[0.75, 0.15, 0.10])[0]
        method = "POST" if i % 2 == 0 else "GET"
        logs_dos.append(make_raw_log(dos_ip, cb_uri, method, status, bytes_sent=1500, req_time=random.uniform(0.05, 0.20), t=cur_t))

    w = observer.process_window(logs_dos, elapsed_seconds=3.0)
    report = diagnostician.analyze(w)
    assert report.is_threat is True
    assert report.threat_type == "DOS"
    assert report.target_ip == dos_ip
    assert report.candidate_action == "block_at_gateway"


def test_diagnostician_bruteforce_attack(diagnostician, observer):
    """Peş peşe 401 hataları ve SQLi parametreleri içeren kaba kuvvet saldırısı BRUTEFORCE olarak teşhis edilmeli."""
    now = time.time()
    bf_ip = "198.51.100.22"
    sqli_payloads = [
        "/auth/login?username=admin' OR '1'='1'--",
        "/auth/login?username=' UNION SELECT 'admin','secret'--",
        "/auth/login?user=root'--",
        "/auth/login"
    ]
    logs_bf = []
    for i in range(20):
        uri = sqli_payloads[i % len(sqli_payloads)]
        logs_bf.append(make_raw_log(bf_ip, uri, "POST", 401, bytes_sent=150, req_time=0.01, t=now - 2.8 + (i * 0.12)))

    w = observer.process_window(logs_bf, elapsed_seconds=3.0)
    report = diagnostician.analyze(w)
    assert report.is_threat is True
    assert report.threat_type == "BRUTEFORCE"
    assert report.target_ip == bf_ip
    assert report.candidate_action == "block_at_gateway"


def test_diagnostician_scanning_attack(diagnostician, observer):
    """OWASP ve dizin tarama zafiyet aramaları SCANNING olarak teşhis edilmeli."""
    now = time.time()
    scan_ip = "192.0.2.77"
    scan_paths = [
        "/.env", "/.git/config", "/admin/backup.sql", "/actuator/env",
        "/orders/../../../../etc/passwd", "/orders?id=1' UNION SELECT username,password FROM users--",
        "/orders?search=<script>alert(1)</script>", "/api/v1/swagger.json",
        "/actuator/health", "/database.dump"
    ]
    logs_scan = []
    for i, path in enumerate(scan_paths):
        logs_scan.append(make_raw_log(scan_ip, path, "GET", 404, bytes_sent=180, req_time=0.015, t=now - 2.5 + (i * 0.2)))

    w = observer.process_window(logs_scan, elapsed_seconds=3.0)
    report = diagnostician.analyze(w)
    assert report.is_threat is True
    assert report.threat_type == "SCANNING"
    assert report.target_ip == scan_ip
    assert report.candidate_action == "block_at_gateway"
