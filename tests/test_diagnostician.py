import time
import random
import secrets
import pytest

from agents.config import SEQ_LEN
from agents.diagnostician import DiagnosticianAgent
from agents.ml.features import extract_step_features, FEATURE_NAMES
from agents.observer import ObserverAgent
from agents.state import system_state


def make_raw_log(
    ip: str,
    uri: str,
    method: str = "GET",
    status: int = 200,
    bytes_sent: int = 512,
    req_time: float = 0.02,
    t: float = None,
) -> dict:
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
        "time_local": "2026-11-25T11:30:00Z",
        "http_user_agent": "Mozilla/5.0 TestEngine/1.0",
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
    assert "L7_DOS" in report.class_probabilities
    assert len(report.attention_weights) == SEQ_LEN


def test_diagnostician_normal_traffic(diagnostician, observer):
    """Olağan meşru kullanıcı trafiği NORMAL olarak sınıflandırılmalı."""
    now = time.time()
    logs = []
    for u in range(1, 8):
        logs.append(make_raw_log(f"198.51.100.{10 + u}", "/orders", "GET", 200, bytes_sent=450, req_time=0.015, t=now - 2.0 + (u * 0.25)))
        logs.append(make_raw_log(f"198.51.100.{10 + u}", "/health", "GET", 200, bytes_sent=120, req_time=0.005, t=now - 1.0 + (u * 0.25)))

    w = observer.process_window(logs, elapsed_seconds=3.0)
    report = diagnostician.analyze(w)
    assert report.is_threat is False
    assert report.threat_type in ["NORMAL", "FLASH_CROWD"]
    assert report.candidate_action == "observe"
    assert report.inference_latency_ms >= 0.0


def test_diagnostician_dos_attack(diagnostician, observer):
    """Tek bir IP'den gelen yüksek hacimli dalgalı DoS trafiği L7_DOS olarak teşhis edilmeli."""
    now = time.time()
    dos_ip = "203.0.113.10"
    logs_dos = []
    cur_t = now - 2.85
    for i in range(70):
        cur_t += random.uniform(0.015, 0.040)
        cb = f"{secrets.token_hex(8)}!${random.randint(1000, 9999)}"
        cb_uri = f"/orders?_cb={cb}&v={i}"
        status = random.choices([200, 500], weights=[0.90, 0.10])[0]
        method = "POST" if i % 2 == 0 else "GET"
        logs_dos.append(make_raw_log(dos_ip, cb_uri, method, status, bytes_sent=1500, req_time=random.uniform(0.05, 0.20), t=cur_t))

    w = observer.process_window(logs_dos, elapsed_seconds=3.0)
    report = diagnostician.analyze(w)
    assert report.is_threat is True
    assert report.threat_type == "L7_DOS"
    assert report.target_ip == dos_ip
    assert report.candidate_action == "block_at_gateway"


def test_diagnostician_bruteforce_attack(diagnostician, observer):
    """Arka plan normal trafiği altında peş peşe 401 üreten kaba kuvvet saldırısı BRUTE_FORCE olarak teşhis edilmeli."""
    rng = random.Random(42)
    now = time.time()
    bf_ip = "198.51.100.80"
    logs_bf = []
    cur_t = now - 2.8
    for _ in range(18):
        cur_t += rng.uniform(0.10, 0.16)
        logs_bf.append(make_raw_log(bf_ip, "/auth/login", "POST", 401, bytes_sent=196, req_time=0.005, t=cur_t))
    for u in range(1, 12):
        u_ip = f"198.51.100.{10 + u}"
        logs_bf.append(make_raw_log(u_ip, f"/orders?page={u % 4 + 1}&sort=price", "GET", 200, bytes_sent=520, req_time=0.005, t=now - 2.5 + u * 0.12))
        logs_bf.append(make_raw_log(u_ip, "/health", "GET", 200, bytes_sent=120, req_time=0.003, t=now - 1.1 + u * 0.08))

    w = observer.process_window(logs_bf, elapsed_seconds=3.0)
    report = diagnostician.analyze(w)
    assert report.is_threat is True
    assert report.threat_type == "BRUTE_FORCE"
    assert report.target_ip == bf_ip
    assert report.candidate_action in ["block_at_gateway", "rate_limit"]


def test_diagnostician_scanning_attack(diagnostician, observer):
    """OWASP ve dizin tarama zafiyet aramaları WEB_SCAN olarak teşhis edilmeli."""
    now = time.time()
    scan_ip = "192.0.2.20"
    scan_paths = [
        "/.env", "/.git/config", "/admin/backup.sql", "/actuator/env",
        "/orders/../../../../etc/passwd", "/orders?id=1' UNION SELECT username,password FROM users--",
        "/orders?search=<script>alert(1)</script>", "/swagger.json",
        "/actuator/health", "/database.sql",
    ]
    logs_scan = [
        make_raw_log(scan_ip, path, "GET", 404, bytes_sent=180, req_time=0.015, t=now - 2.5 + i * 0.2)
        for i, path in enumerate(scan_paths)
    ]

    w = observer.process_window(logs_scan, elapsed_seconds=3.0)
    report = diagnostician.analyze(w)
    assert report.is_threat is True
    assert report.threat_type == "WEB_SCAN"
    assert report.target_ip == scan_ip
    assert report.candidate_action == "block_at_gateway"


def test_diagnostician_multi_ip_batch_catches_stealth_c2_behind_noisy_normal_ip(diagnostician, observer):
    """
    Eski tek-IP kör noktası testi:
    Meşru bir IP (198.51.100.15) daha fazla istek gönderip top_ips[0] olsa bile,
    toplu (batch) teşhis 3 ardışık 3s pencere boyunca sinsi C2 IP'sini (172.28.0.50) yakalamalı.
    """
    now = time.time()
    noisy_normal = "198.51.100.15"
    stealth_c2 = "172.28.0.50"

    w = None
    for win_idx in range(3):
        t0 = now - 9.0 + win_idx * 3.0
        logs = []
        for i in range(4):
            logs.append(make_raw_log(noisy_normal, f"/orders?page={i % 3 + 1}", "GET", 200, bytes_sent=500, t=t0 + 0.2 + i * 0.6))
        for u in range(1, 5):
            normal_ip = f"198.51.100.{10 + u}"
            logs.append(make_raw_log(normal_ip, "/orders", "GET", 200, bytes_sent=480, t=t0 + 0.4 + u * 0.35))
            if (u + win_idx) % 2 == 0:
                logs.append(make_raw_log(normal_ip, "/health", "GET", 200, bytes_sent=120, t=t0 + 1.9 + u * 0.15))

        for step in range(3):
            ts = t0 + 0.3 + step * 1.0
            if step == 1:
                logs.append(make_raw_log(stealth_c2, "/orders/export", "GET", 200, bytes_sent=40000, t=ts))
            else:
                logs.append(make_raw_log(stealth_c2, f"/orders?sync={secrets.token_hex(8)}&v=2", "GET", 200, bytes_sent=512, t=ts))

        w = observer.process_window(logs, elapsed_seconds=3.0)

    assert w.top_ips[0].ip == noisy_normal
    reports = diagnostician.analyze_window(w)
    assert any(r.is_threat and r.target_ip == stealth_c2 and r.threat_type == "C2_EXFIL" for r in reports)
    assert not any(r.is_threat and r.target_ip == noisy_normal for r in reports)


def test_rolling_24s_c2_beaconing_and_408_features(observer):
    """Kayan 24s pencere C2 beacon_score > 0.8 ve Slowloris status_408_ratio == 1.0 üretmeli."""
    now = time.time()
    c2_ip = "172.28.0.60"
    for step in range(3):
        t0 = now - 9.0 + step * 3.0
        entries = [
            make_raw_log(c2_ip, f"/orders?sync={secrets.token_hex(8)}&v=2", "GET", 200, bytes_sent=512, t=t0 + 0.5),
            make_raw_log(c2_ip, f"/orders?sync={secrets.token_hex(8)}&v=2", "GET", 200, bytes_sent=512, t=t0 + 2.0),
        ]
        observer.process_window(entries, elapsed_seconds=3.0)

    seq = observer.tracker.get_ip_sequence(c2_ip)
    beacon_idx = FEATURE_NAMES.index("beacon_score")
    assert seq[-1, beacon_idx] > 0.8

    slow_reqs = [
        {"method": "GET", "uri": "/orders", "status": 408, "bytes_sent": 150, "request_time": 5.0, "t": now - 1.0},
        {"method": "GET", "uri": "/orders", "status": 408, "bytes_sent": 150, "request_time": 5.0, "t": now - 0.5},
    ]
    vec = extract_step_features(slow_reqs)
    assert vec[FEATURE_NAMES.index("status_408_ratio")] == 1.0


def test_baseline_poisoning_guard_respects_is_alarm_active(observer):
    """system_state.is_alarm_active=True iken baseline_payload_bytes zehirlenmemeli."""
    system_state.reset_for_test()
    system_state.baseline_payload_bytes = 500.0
    system_state.is_alarm_active = True

    now = time.time()
    logs = [make_raw_log("172.28.0.50", "/orders/export", "GET", 200, bytes_sent=40000, t=now - 0.5)]
    observer.process_window(logs, elapsed_seconds=3.0)
    assert system_state.baseline_payload_bytes == 500.0

