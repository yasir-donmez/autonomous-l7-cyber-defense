import asyncio
from pathlib import Path

from agents.ml.features import extract_step_features, FEATURE_NAMES
from agents.observer import ObserverAgent
from agents.state import system_state
from simulation.config import ATTACK_CLASSES, BENIGN_IP_POOL
from simulation.drivers.python_driver import PythonDriver
from simulation.normal_traffic import NormalTrafficSimulator
from simulation.pipeline.dataset_builder import DatasetBuilder
from simulation.pipeline.labeler import GroundTruthLabeler
from simulation.pipeline.manifest import ScenarioManifestRecord
from simulation.pipeline.splitter import DatasetSplitter, HELD_OUT_TEST_SCENARIOS
from simulation.schema import ScenarioConfig
from simulation.validator import validate_all_scenarios


def test_all_yaml_scenarios_valid_and_clean():
    scenarios_dir = Path("simulation/scenarios")
    yaml_files = sorted(scenarios_dir.glob("*.yaml"))
    assert len(yaml_files) == 14
    assert not (scenarios_dir / "api_scraping_sample.yaml").exists()
    invalid = validate_all_scenarios(scenarios_dir)
    assert invalid == 0


def test_post_request_body_sqli_detected_in_features_and_observer():
    """POST /auth/login JSON gövdesindeki SQLi yükleri logdan özniteliklere yansımalı."""
    system_state.reset_for_test()
    obs = ObserverAgent(log_path="")
    logs = [
        {
            "remote_addr": "192.0.2.20",
            "request_method": "POST",
            "request_uri": "/auth/login",
            "request_body": '{"username": "admin\' OR \'1\'=\'1\'--", "password": "x"}',
            "status": 401,
            "bytes_sent": 180,
            "request_time": 0.01,
            "msec": f"{1000.0 + i * 0.2:.3f}",
        }
        for i in range(6)
    ]
    obs.process_window(logs, elapsed_seconds=3.0)
    seq = obs.tracker.get_ip_sequence("192.0.2.20")
    sqli_idx = FEATURE_NAMES.index("sqli_score_max")
    s401_idx = FEATURE_NAMES.index("status_401_ratio")
    assert seq[-1, sqli_idx] > 0.0
    assert seq[-1, s401_idx] == 1.0


def test_extract_step_features_body_xss_and_traversal():
    reqs = [
        {
            "method": "POST",
            "uri": "/orders",
            "request_body": "<script>alert(1)</script> ../../etc/passwd",
            "status": 400,
            "bytes_sent": 200,
            "request_time": 0.01,
            "t": 100.0,
        }
    ]
    vec = extract_step_features(reqs)
    assert vec[FEATURE_NAMES.index("xss_score_max")] > 0.0
    assert vec[FEATURE_NAMES.index("traversal_score_max")] > 0.0


def test_python_driver_variant_routing_and_realistic_c2(monkeypatch):
    called = []
    c2_urls = []

    async def fake_flood(self, client, scenario, base_url, ip_pool, end_time, rng):
        called.append(("http_flood", scenario.name))

    async def fake_slowloris(self, scenario, base_url, ip_pool, end_time, rng):
        called.append(("slowloris", scenario.name))

    async def fake_spray(self, client, scenario, base_url, ip_pool, end_time, rng):
        called.append(("password_spray", scenario.name))

    async def fake_stuffing(self, client, scenario, base_url, ip_pool, end_time, rng):
        called.append(("credential_stuffing", scenario.name))

    async def fake_owasp(self, client, scenario, base_url, ip_pool, end_time, rng):
        called.append(("owasp_probes", scenario.name))

    monkeypatch.setattr(PythonDriver, "_run_http_flood", fake_flood)
    monkeypatch.setattr(PythonDriver, "_run_slowloris", fake_slowloris)
    monkeypatch.setattr(PythonDriver, "_run_password_spray", fake_spray)
    monkeypatch.setattr(PythonDriver, "_run_credential_stuffing", fake_stuffing)
    monkeypatch.setattr(PythonDriver, "_run_owasp_probes", fake_owasp)

    class DummyResp:
        status_code = 200

    async def fake_get(self, url, headers=None, **kwargs):
        c2_urls.append(url)
        return DummyResp()

    import httpx
    monkeypatch.setattr(httpx.AsyncClient, "get", fake_get)

    drv = PythonDriver()
    configs = [
        ScenarioConfig(
            name="dos_http_flood_single",
            category="L7_DOS",
            duration_seconds=3,
            target={"endpoint": "/orders", "method": "POST"},
            driver={"type": "python_custom", "variant": "http_flood", "rps": 60.0, "concurrency": 2},
        ),
        ScenarioConfig(
            name="dos_slowloris_slowhttptest",
            category="L7_DOS",
            duration_seconds=3,
            target={"endpoint": "/orders", "method": "GET"},
            driver={"type": "slowhttptest", "variant": "slowloris", "concurrency": 10},
        ),
        ScenarioConfig(
            name="bruteforce_password_spray",
            category="BRUTE_FORCE",
            duration_seconds=3,
            target={"endpoint": "/auth/login", "method": "POST"},
            driver={"type": "python_custom", "variant": "password_spray", "rps": 8.0, "concurrency": 2},
        ),
        ScenarioConfig(
            name="bruteforce_credential_stuffing",
            category="BRUTE_FORCE",
            duration_seconds=3,
            target={"endpoint": "/auth/login", "method": "POST"},
            driver={"type": "python_custom", "variant": "credential_stuffing", "rps": 10.0, "concurrency": 2},
        ),
        ScenarioConfig(
            name="scan_owasp_probes",
            category="WEB_SCAN",
            duration_seconds=3,
            target={"endpoint": "/orders", "method": "GET"},
            driver={"type": "python_custom", "variant": "owasp_probes", "rps": 10.0, "concurrency": 2},
        ),
    ]
    for cfg in configs:
        asyncio.run(drv.execute(cfg, "http://localhost:80"))

    assert called == [
        ("http_flood", "dos_http_flood_single"),
        ("slowloris", "dos_slowloris_slowhttptest"),
        ("password_spray", "bruteforce_password_spray"),
        ("credential_stuffing", "bruteforce_credential_stuffing"),
        ("owasp_probes", "scan_owasp_probes"),
    ]

    # C2 gerçekçilik denetimi: ?beacon=heartbeat veya /auth/tokens içermemeli
    c2_cfg = ScenarioConfig(
        name="c2_beaconing_exfil",
        category="C2_EXFIL",
        duration_seconds=3,
        target={"endpoint": "/orders", "method": "GET"},
        driver={"type": "python_custom", "variant": "c2_exfil", "concurrency": 1, "tool_args": {"beacon_interval_sec": 0.6, "exfil_every_n": 2}},
        client={"ip_pool": ["172.28.0.50"]},
    )
    asyncio.run(PythonDriver().execute(c2_cfg, "http://localhost:80"))
    assert len(c2_urls) >= 2
    assert all("beacon" not in u and "heartbeat" not in u and "/auth/tokens" not in u for u in c2_urls)
    assert any("/orders/export" in u for u in c2_urls)


def test_normal_traffic_imperfect_customer_produces_401_and_404(monkeypatch):
    import httpx

    class FakeResp:
        def __init__(self, code):
            self.status_code = code

        def json(self):
            return {"token": "tok"}

    async def fake_get(self, url, **kwargs):
        return FakeResp(404 if "/orders/item-" in url else 200)

    async def fake_post(self, url, json=None, **kwargs):
        if "/auth/login" in url and isinstance(json, dict) and str(json.get("password", "")).endswith("_typo"):
            return FakeResp(401)
        return FakeResp(200)

    async def fast_sleep(_):
        return None

    monkeypatch.setattr(httpx.AsyncClient, "get", fake_get)
    monkeypatch.setattr(httpx.AsyncClient, "post", fake_post)
    monkeypatch.setattr(asyncio, "sleep", fast_sleep)

    sim = NormalTrafficSimulator(target_url="http://localhost:80", seed=7)
    async def run_many():
        async with httpx.AsyncClient() as client:
            for i in range(40):
                await sim._imperfect_customer_journey(client, BENIGN_IP_POOL[i % len(BENIGN_IP_POOL)])

    asyncio.run(run_many())
    assert 404 in sim.stats["status_codes"]
    assert 401 in sim.stats["status_codes"]
    assert 200 in sim.stats["status_codes"]


def test_labeler_builder_and_zero_leakage_splitter(tmp_path):
    manifests = []
    raw_logs = []
    t_base = 10000.0

    scenario_specs = [
        ("run-01", "normal_ecommerce", "NORMAL", [], BENIGN_IP_POOL[:10], "/orders", 200, 512),
        ("run-02", "flash_crowd_campaign", "FLASH_CROWD", [], BENIGN_IP_POOL[10:20], "/orders", 200, 512),
        ("run-03", "ddos_http_flood_k6", "L7_DOS", [f"203.0.113.{20 + i}" for i in range(6)], BENIGN_IP_POOL[:2], "/orders", 200, 512),
        ("run-04", "dos_slowloris_slowhttptest", "L7_DOS", ["203.0.113.30"], BENIGN_IP_POOL[:2], "/orders", 408, 128),
        ("run-05", "bruteforce_credential_stuffing", "BRUTE_FORCE", [f"198.51.100.{80 + i}" for i in range(6)], BENIGN_IP_POOL[:2], "/auth/login", 401, 180),
        ("run-06", "bruteforce_password_spray", "BRUTE_FORCE", ["198.51.100.90", "198.51.100.91"], BENIGN_IP_POOL[:2], "/auth/login", 401, 180),
        ("run-07", "scan_directory_ffuf", "WEB_SCAN", [f"192.0.2.{10 + i}" for i in range(6)], BENIGN_IP_POOL[:2], "/.env", 404, 210),
        ("run-08", "scan_sqli_sqlmap", "WEB_SCAN", ["192.0.2.30"], BENIGN_IP_POOL[:2], "/orders?id=1' OR 1=1--", 200, 512),
        ("run-09", "c2_beaconing_exfil", "C2_EXFIL", [f"172.28.0.{50 + i}" for i in range(6)], BENIGN_IP_POOL[:2], "/orders/export", 200, 40000),
        ("run-10", "c2_stealth_exfil", "C2_EXFIL", ["172.28.0.60", "172.28.0.61"], BENIGN_IP_POOL[:2], "/orders/export", 200, 40000),
    ]

    for idx, (run_id, sc_name, cat, atk_ips, ben_ips, uri, status, bytes_sent) in enumerate(scenario_specs):
        t0 = t_base + idx * 100.0
        t1 = t0 + 30.0
        manifests.append(
            ScenarioManifestRecord(
                run_id=run_id,
                scenario_name=sc_name,
                category=cat,
                start_time=t0,
                end_time=t1,
                duration_seconds=30.0,
                attacker_ips=atk_ips,
                benign_ips=ben_ips,
            )
        )
        target_ips = atk_ips if atk_ips else ben_ips
        for ip in target_ips:
            for step in range(9):
                raw_logs.append(
                    {
                        "msec": f"{t0 + 1.0 + step * 3.0:.3f}",
                        "x_forwarded_for": ip,
                        "remote_addr": ip,
                        "request_method": "POST" if cat == "BRUTE_FORCE" else "GET",
                        "request_uri": uri,
                        "status": status,
                        "bytes_sent": bytes_sent,
                        "request_time": 0.02,
                    }
                )

    labeled = GroundTruthLabeler.label_log_entries(raw_logs, manifests)
    builder = DatasetBuilder()
    X, y, ips, scenarios, groups = builder.build_dataset_from_labeled_logs(labeled)

    assert len(X) > 0
    assert set(int(v) for v in y) == set(range(len(ATTACK_CLASSES)))

    master_npz = tmp_path / "master.npz"
    builder.save_dataset(X, y, ips, scenarios, master_npz, group_tags=groups)

    splitter = DatasetSplitter(seed=42)
    stats = splitter.split_dataset(master_npz, tmp_path)
    assert stats["zero_group_leakage"] is True

    import numpy as np
    train_d = np.load(tmp_path / "train.npz")
    val_d = np.load(tmp_path / "val.npz")
    test_d = np.load(tmp_path / "test.npz")

    # Hold-out senaryolar asla train veya val içinde olmamalı
    assert set(str(s) for s in train_d["scenario_ids"]).isdisjoint(HELD_OUT_TEST_SCENARIOS)
    assert set(str(s) for s in val_d["scenario_ids"]).isdisjoint(HELD_OUT_TEST_SCENARIOS)
    assert any(str(s) in HELD_OUT_TEST_SCENARIOS for s in test_d["scenario_ids"])

    # Grup kimlikleri kümeler arasında tamamen ayrık olmalı (Zero Group Leakage)
    tr_g = set(str(g) for g in train_d["group_ids"])
    va_g = set(str(g) for g in val_d["group_ids"])
    te_g = set(str(g) for g in test_d["group_ids"])
    assert tr_g.isdisjoint(va_g)
    assert tr_g.isdisjoint(te_g)
    assert va_g.isdisjoint(te_g)


def test_balance_by_group_caps_normal_without_breaking_groups():
    import numpy as np

    builder = DatasetBuilder()
    seqs, ys, ips, scs, grps = [], [], [], [], []
    # NORMAL: 30 grup x 5 sekans = 150 sekans
    for g in range(30):
        sc = "normal_ecommerce" if g < 10 else "ddos_http_flood_k6"
        for _ in range(5):
            seqs.append(np.zeros((8, 24), dtype=np.float32))
            ys.append(0)
            ips.append(f"198.51.100.{10 + g}")
            scs.append(sc)
            grps.append(f"{sc}|run-01|198.51.100.{10 + g}")

    # 4 saldırı sınıfı: her biri 4 grup x 5 sekans = 20 sekans (medyan = 20)
    for cls_idx, (cat, sc_name) in [
        (2, ("L7_DOS", "ddos_http_flood_k6")),
        (3, ("BRUTE_FORCE", "bruteforce_credential_stuffing")),
        (4, ("WEB_SCAN", "scan_sqli_sqlmap")),
        (5, ("C2_EXFIL", "c2_stealth_exfil")),
    ]:
        for g in range(4):
            for _ in range(5):
                seqs.append(np.zeros((8, 24), dtype=np.float32))
                ys.append(cls_idx)
                ips.append(f"10.0.{cls_idx}.{g}")
                scs.append(sc_name)
                grps.append(f"{sc_name}|run-02|10.0.{cls_idx}.{g}")

    X = np.array(seqs, dtype=np.float32)
    y = np.array(ys, dtype=np.int64)
    _, y_b, _, sc_b, grp_b = builder.balance_by_group(X, y, ips, scs, grps, max_ratio_vs_median=1.35, seed=42)

    normal_count = int(np.sum(y_b == 0))
    assert normal_count <= 30  # 20 * 1.35 = 27 -> tam grup sınırıyla <= 30
    # Hold-out senaryolar eksiksiz korunmalı
    assert sum(1 for s in sc_b if s == "scan_sqli_sqlmap") == 20
    assert sum(1 for s in sc_b if s == "c2_stealth_exfil") == 20
    # Seçilen her grup ya tam alınmış ya hiç alınmamış olmalı
    for g in set(grp_b):
        assert grp_b.count(g) == 5

