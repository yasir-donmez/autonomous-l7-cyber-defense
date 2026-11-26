"""
agents.ml.test_live_pipeline
~~~~~~~~~~~~~~~~~~~~~~~~~~~~
Uçtan Uca Canlı Boru Hattı (End-to-End Live Pipeline) Doğrulama Testi:
  1. Nginx Ham Log Ayrıştırıcı & 24-Öznitelik Çıkarımı (ObserverAgent & BehaviorTracker)
  2. CyberHybridNet Toplu (Batch) Çıkarsama (DLInferenceEngine & DiagnosticianAgent)
  3. Kırmızı Çizgi ve Nöral Güven Denetçisi (VerifierAgent)
  4. 7 Kritik Senaryo:
     - Senaryo 1: Meşru Trafik (NORMAL) -> Observe
     - Senaryo 2: İndirim İzdihamı (FLASH_CROWD) -> Observe
     - Senaryo 3: Kimlik Bilgisi Kaba Kuvvet (BRUTE_FORCE) -> Block
     - Senaryo 4: Dalgalı L7 DoS (L7_DOS) -> Block
     - Senaryo 5: OWASP Web Zafiyet Taraması (WEB_SCAN) -> Block
     - Senaryo 6: Gizli C2 Beaconing & Veri Sızdırma (C2_EXFIL) -> Isolate
     - Senaryo 7: Kırmızı Çizgi Korumalı Altyapı (ALLOWLIST) -> VETOED
"""

import sys
import time
import random
import secrets

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")

from agents.observer import ObserverAgent
from agents.diagnostician import DiagnosticianAgent
from agents.verifier import VerifierAgent
from agents.models import IndictmentReport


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


def run_pipeline_test() -> None:
    print("[Pipeline Test]: Siber Savunma Otonom Boru Hattı Testi Başlatılıyor...\n")

    observer = ObserverAgent(log_path="")
    diagnostician = DiagnosticianAgent()
    verifier = VerifierAgent()
    test_results = []

    # 1. NORMAL
    print("--- SENARYO 1: Meşru Kullanıcı Trafiği (NORMAL) ---")
    observer.reset()
    now = time.time()
    logs_normal = []
    for u in range(1, 8):
        logs_normal.append(make_raw_log(f"198.51.100.{10 + u}", "/orders", "GET", 200, bytes_sent=450, req_time=0.015, t=now - 2.0 + u * 0.25))
        logs_normal.append(make_raw_log(f"198.51.100.{10 + u}", "/health", "GET", 200, bytes_sent=120, req_time=0.005, t=now - 1.0 + u * 0.25))

    w1 = observer.process_window(logs_normal, elapsed_seconds=3.0)
    ind1 = diagnostician.analyze(w1)
    ver1 = verifier.audit(ind1, w1)
    print(f"  Analist Teşhisi : {ind1.threat_type} (Güven: %{int(ind1.confidence*100)}) | Tehdit mi: {ind1.is_threat}")
    print(f"  Müfettiş Hükmü  : {ver1.verdict} | Onaylanan Eylem: {ver1.approved_action}")
    assert ind1.threat_type == "NORMAL", f"Beklenen NORMAL, alınan: {ind1.threat_type}"
    assert ind1.is_threat is False
    assert ver1.verdict == "APPROVED" and ver1.approved_action == "observe"
    test_results.append(("Senaryo 1: NORMAL Trafik", True))

    # 2. FLASH_CROWD (35 IP, karma GET/POST ve üstel varış aralıkları)
    print("\n--- SENARYO 2: İndirim İzdihamı (FLASH_CROWD) ---")
    observer.reset()
    rng_fc = random.Random(42)
    now = time.time()
    w2 = None
    for w_idx in range(2):
        t0 = now - 6.0 + w_idx * 3.0
        logs_fc = []
        for ip_idx in range(1, 36):
            c_ip = f"198.51.100.{10 + ip_idx}"
            t_cur = t0 + rng_fc.uniform(0.05, 0.4)
            for step in range(5):
                t_cur += rng_fc.expovariate(1.8)
                if t_cur >= t0 + 2.95:
                    break
                is_post = (step % 3 == 1)
                logs_fc.append(make_raw_log(c_ip, "/orders", "POST" if is_post else "GET", 200, bytes_sent=800, req_time=0.005, t=t_cur))
        w2 = observer.process_window(logs_fc, elapsed_seconds=3.0)

    ind2 = diagnostician.analyze(w2)
    ver2 = verifier.audit(ind2, w2)
    print(f"  Analist Teşhisi : {ind2.threat_type} (Güven: %{int(ind2.confidence*100)}) | Tehdit mi: {ind2.is_threat}")
    print(f"  Müfettiş Hükmü  : {ver2.verdict} | Onaylanan Eylem: {ver2.approved_action}")
    assert ind2.threat_type == "FLASH_CROWD", f"Beklenen FLASH_CROWD, alınan: {ind2.threat_type}"
    assert ind2.is_threat is False
    assert ver2.approved_action == "observe"
    test_results.append(("Senaryo 2: FLASH_CROWD İzdihamı", True))

    # 3. BRUTE_FORCE (arka plan normal trafiği eşliğinde tekil saldırgan IP)
    print("\n--- SENARYO 3: Kimlik Bilgisi Kaba Kuvvet (BRUTE_FORCE) ---")
    observer.reset()
    rng_bf = random.Random(42)
    now = time.time()
    bf_ip = "198.51.100.80"
    logs_bf = []
    cur_t = now - 2.8
    for _ in range(18):
        cur_t += rng_bf.uniform(0.10, 0.16)
        logs_bf.append(make_raw_log(bf_ip, "/auth/login", "POST", 401, bytes_sent=196, req_time=0.005, t=cur_t))
    for u in range(1, 12):
        u_ip = f"198.51.100.{10 + u}"
        logs_bf.append(make_raw_log(u_ip, f"/orders?page={u % 4 + 1}&sort=price", "GET", 200, bytes_sent=520, req_time=0.005, t=now - 2.5 + u * 0.12))
        logs_bf.append(make_raw_log(u_ip, "/health", "GET", 200, bytes_sent=120, req_time=0.003, t=now - 1.1 + u * 0.08))

    w3 = observer.process_window(logs_bf, elapsed_seconds=3.0)
    ind3 = diagnostician.analyze(w3)
    ver3 = verifier.audit(ind3, w3)
    print(f"  Analist Teşhisi : {ind3.threat_type} (Güven: %{int(ind3.confidence*100)}) | Hedef: {ind3.target_ip}")
    print(f"  Müfettiş Hükmü  : {ver3.verdict} | Onaylanan Eylem: {ver3.approved_action}")
    assert ind3.threat_type == "BRUTE_FORCE", f"Beklenen BRUTE_FORCE, alınan: {ind3.threat_type}"
    assert ind3.is_threat is True and ind3.target_ip == bf_ip
    assert ver3.verdict in ("APPROVED", "DOWNGRADED") and ver3.approved_action in ("block_at_gateway", "rate_limit")
    test_results.append(("Senaryo 3: BRUTE_FORCE Saldırısı", True))

    # 4. L7_DOS
    print("\n--- SENARYO 4: Dalgalı L7 DoS & Cache-Buster (L7_DOS) ---")
    observer.reset()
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

    w4 = observer.process_window(logs_dos, elapsed_seconds=3.0)
    ind4 = diagnostician.analyze(w4)
    ver4 = verifier.audit(ind4, w4)
    print(f"  Analist Teşhisi : {ind4.threat_type} (Güven: %{int(ind4.confidence*100)}) | Hedef: {ind4.target_ip}")
    print(f"  Müfettiş Hükmü  : {ver4.verdict} | Onaylanan Eylem: {ver4.approved_action}")
    assert ind4.threat_type == "L7_DOS", f"Beklenen L7_DOS, alınan: {ind4.threat_type}"
    assert ind4.is_threat is True and ind4.target_ip == dos_ip
    assert ver4.verdict == "APPROVED" and ver4.approved_action == "block_at_gateway"
    test_results.append(("Senaryo 4: L7_DOS Saldırısı", True))

    # 5. WEB_SCAN
    print("\n--- SENARYO 5: OWASP Web Zafiyet & Keşif Taraması (WEB_SCAN) ---")
    observer.reset()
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

    w5 = observer.process_window(logs_scan, elapsed_seconds=3.0)
    ind5 = diagnostician.analyze(w5)
    ver5 = verifier.audit(ind5, w5)
    print(f"  Analist Teşhisi : {ind5.threat_type} (Güven: %{int(ind5.confidence*100)}) | Hedef: {ind5.target_ip}")
    print(f"  Müfettiş Hükmü  : {ver5.verdict} | Onaylanan Eylem: {ver5.approved_action}")
    assert ind5.threat_type == "WEB_SCAN", f"Beklenen WEB_SCAN, alınan: {ind5.threat_type}"
    assert ind5.is_threat is True and ind5.target_ip == scan_ip
    assert ver5.verdict == "APPROVED" and ver5.approved_action == "block_at_gateway"
    test_results.append(("Senaryo 5: WEB_SCAN Keşif Taraması", True))

    # 6. C2_EXFIL (3 ardışık 3s pencerede 0.9s periyodik beaconing + /orders/export)
    print("\n--- SENARYO 6: Gizli C2 Beaconing & Veri Sızdırma (C2_EXFIL) ---")
    observer.reset()
    now = time.time()
    c2_ip = "172.28.0.50"
    w6 = None
    for win_idx in range(3):
        t0 = now - 9.0 + win_idx * 3.0
        logs_c2 = []
        for step in range(3):
            ts = t0 + 0.3 + step * 0.9
            if step == 1:
                logs_c2.append(make_raw_log(c2_ip, "/orders/export", "GET", 200, bytes_sent=38000, req_time=0.02, t=ts))
            else:
                logs_c2.append(make_raw_log(c2_ip, f"/orders?sync={secrets.token_hex(8)}&v=2", "GET", 200, bytes_sent=512, req_time=0.01, t=ts))
        for u in range(1, 9):
            logs_c2.append(make_raw_log(f"198.51.100.{10 + u}", "/orders", "GET", 200, bytes_sent=450, req_time=0.01, t=t0 + 0.2 + u * 0.25))
        w6 = observer.process_window(logs_c2, elapsed_seconds=3.0)

    ind6 = diagnostician.analyze(w6)
    ver6 = verifier.audit(ind6, w6)
    print(f"  Analist Teşhisi : {ind6.threat_type} (Güven: %{int(ind6.confidence*100)}) | Hedef: {ind6.target_ip}")
    print(f"  Müfettiş Hükmü  : {ver6.verdict} | Onaylanan Eylem: {ver6.approved_action}")
    assert ind6.threat_type == "C2_EXFIL", f"Beklenen C2_EXFIL, alınan: {ind6.threat_type}"
    assert ind6.is_threat is True and ind6.target_ip == c2_ip
    assert ver6.verdict == "APPROVED" and ver6.approved_action in ("isolate", "block_at_gateway")
    test_results.append(("Senaryo 6: C2_EXFIL Sızdırma", True))

    # 7. ALLOWLIST VETO
    print("\n--- SENARYO 7: Kırmızı Çizgi Korumalı Altyapı Denetimi (ALLOWLIST) ---")
    ind_fake = IndictmentReport(
        is_threat=True,
        threat_type="L7_DOS",
        confidence=0.99,
        target_ip="127.0.0.1",
        candidate_action="block_at_gateway",
        forensic_evidence="Altyapı bileşenine yönelik yanlış suçlama",
    )
    ver7 = verifier.audit(ind_fake)
    print(f"  Suçlanan Hedef  : {ind_fake.target_ip} (Korumalı Altyapı)")
    print(f"  Müfettiş Hükmü  : {ver7.verdict} | Kırmızı Çizgi Engeli: {ver7.is_red_line_rejection}")
    assert ver7.verdict == "VETOED" and ver7.is_red_line_rejection is True and ver7.approved_action == "observe"
    test_results.append(("Senaryo 7: ALLOWLIST Kırmızı Çizgi Veto", True))

    print("\n================ BORU HATTI DOĞRULAMA ÖZETİ ================")
    for name, _ in test_results:
        print(f"  - {name:<45}: GEÇTİ (PASSED)")
    print("============================================================")
    print("[BAŞARILI]: Tüm 7 siber güvenlik senaryosu sıfır hatayla doğrulandı!")


if __name__ == "__main__":
    run_pipeline_test()
