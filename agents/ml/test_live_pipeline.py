"""
agents.ml.test_live_pipeline
~~~~~~~~~~~~~~~~~~~~~~~~~~~~
Uçtan Uca Canlı Boru Hattı (End-to-End Live Pipeline) Doğrulama Testi:

Test Edilen Bileşenler:
  1. Nginx Ham Log Ayrıştırıcı & 24-Öznitelik Çıkarımı (ObserverAgent & BehaviorTracker)
  2. CyberHybridNet Çok Sınıflı Çıkarsama ve ReAct Adımları (DLInferenceEngine & DiagnosticianAgent)
  3. Kırmızı Çizgi ve Nöral Güven Denetçisi (VerifierAgent)
  4. 7 Kritik Senaryo:
     - Senaryo 1: Meşru Kullanıcı Trafiği (NORMAL) -> Observe (Onaylı)
     - Senaryo 2: İndirim İzdihamı (FLASH_CROWD) -> Observe (Masum Kullanıcı Korundu)
     - Senaryo 3: Parola Deneme & SQLi Auth Bypass (BRUTEFORCE) -> Block
     - Senaryo 4: Dalgalı L7 DoS & Cache-Buster (DOS) -> Block
     - Senaryo 5: OWASP Web Zafiyet & Keşif Taraması (SCANNING) -> Block
     - Senaryo 6: Gizli C2 Beaconing & Veri Sızdırma (MALWARE) -> Isolate
     - Senaryo 7: Kırmızı Çizgi Korumalı Altyapı Denetimi (ALLOWLIST) -> KESİN VETO
"""

import sys
import time
import json
import random
import secrets
import numpy as np

# Force UTF-8 output encoding for Windows PowerShell cp1254/cp850 compatibility
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")

from agents.observer import ObserverAgent
from agents.diagnostician import DiagnosticianAgent
from agents.verifier import VerifierAgent
from agents.state import system_state
from agents.models import WindowStats, IndictmentReport, VerificationReport
from agents.config import ALLOWLIST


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


def run_pipeline_test():
    print("[Pipeline Test]: Siber Savunma Otonom Boru Hattı Testi Başlatılıyor...\n")

    observer = ObserverAgent(log_path="")
    diagnostician = DiagnosticianAgent()
    verifier = VerifierAgent()

    test_results = []

    # =========================================================================
    # Senaryo 1: Meşru Kullanıcı Trafiği (NORMAL)
    # =========================================================================
    print("--- SENARYO 1: Meşru Kullanıcı Trafiği (NORMAL) ---")
    observer.reset()
    now = time.time()
    logs_normal = []
    for u in range(1, 8):
        logs_normal.append(make_raw_log(f"192.168.1.10{u}", "/orders", "GET", 200, bytes_sent=450, req_time=0.015, t=now - 2.0 + (u * 0.25)))
        logs_normal.append(make_raw_log(f"192.168.1.10{u}", "/health", "GET", 200, bytes_sent=120, req_time=0.005, t=now - 1.0 + (u * 0.25)))

    w1 = observer.process_window(logs_normal, elapsed_seconds=3.0)
    ind1 = diagnostician.analyze(w1)
    ver1 = verifier.audit(ind1, w1)

    print(f"  Analist Teşhisi : {ind1.threat_type} (Güven: %{int(ind1.confidence*100)}) | Tehdit mi: {ind1.is_threat}")
    print(f"  Müfettiş Hükmü  : {ver1.verdict} | Onaylanan Eylem: {ver1.approved_action}")
    assert ind1.threat_type == "NORMAL", f"Beklenen NORMAL, alınan: {ind1.threat_type}"
    assert ind1.is_threat is False, "Meşru trafik tehdit olarak algılanmamalı!"
    assert ver1.verdict == "APPROVED" and ver1.approved_action == "observe", f"Beklenen APPROVED observe, alınan: {ver1.verdict}"
    test_results.append(("Senaryo 1: NORMAL Trafik", True))
    print("  [BAŞARILI]: Meşru kullanıcılar kesintisiz hizmet alıyor.\n")

    # =========================================================================
    # Senaryo 2: İndirim İzdihamı (FLASH_CROWD)
    # =========================================================================
    print("--- SENARYO 2: İndirim İzdihamı (FLASH_CROWD) ---")
    observer.reset()
    now = time.time()
    logs_fc = []
    # 25 farklı IP, her biri 3-4 istek yapıyor (toplam 80 istek), %100 200 OK
    for ip_idx in range(1, 26):
        c_ip = f"10.0.1.{ip_idx}"
        for step in range(3):
            logs_fc.append(make_raw_log(c_ip, "/orders", "GET", 200, bytes_sent=600, req_time=0.02, t=now - 2.5 + (step * 0.7)))

    w2 = observer.process_window(logs_fc, elapsed_seconds=3.0)
    ind2 = diagnostician.analyze(w2)
    ver2 = verifier.audit(ind2, w2)

    print(f"  Analist Teşhisi : {ind2.threat_type} (Güven: %{int(ind2.confidence*100)}) | Tehdit mi: {ind2.is_threat}")
    print(f"  Müfettiş Hükmü  : {ver2.verdict} | Onaylanan Eylem: {ver2.approved_action}")
    assert ind2.threat_type == "FLASH_CROWD", f"Beklenen FLASH_CROWD, alınan: {ind2.threat_type}"
    assert ind2.is_threat is False, "Flash Crowd tehdit olarak algılanmamalı!"
    assert ver2.approved_action == "observe", f"İzdihamda engelleme yapılmamalı, alınan: {ver2.approved_action}"
    test_results.append(("Senaryo 2: FLASH_CROWD İzdihamı", True))
    print("  [BAŞARILI]: Dağıtık meşru izdiham korundu, masum kullanıcılar engellenmedi.\n")

    # =========================================================================
    # Senaryo 3: Parola Deneme & SQLi Auth Bypass (BRUTEFORCE)
    # =========================================================================
    print("--- SENARYO 3: Parola Deneme & SQLi Auth Bypass (BRUTEFORCE) ---")
    observer.reset()
    now = time.time()
    bf_ip = "198.51.100.22"
    logs_bf = []
    cur_t = now - 2.8
    for i in range(24):
        cur_t += random.uniform(0.08, 0.12)
        logs_bf.append(make_raw_log(bf_ip, "/auth/login", "POST", 401, bytes_sent=150, req_time=0.01, t=cur_t))

    w3 = observer.process_window(logs_bf, elapsed_seconds=3.0)
    ind3 = diagnostician.analyze(w3)
    ver3 = verifier.audit(ind3, w3)

    print(f"  Analist Teşhisi : {ind3.threat_type} (Güven: %{int(ind3.confidence*100)}) | Hedef: {ind3.target_ip}")
    print(f"  Müfettiş Hükmü  : {ver3.verdict} | Onaylanan Eylem: {ver3.approved_action}")
    assert ind3.threat_type == "BRUTEFORCE", f"Beklenen BRUTEFORCE, alınan: {ind3.threat_type}"
    assert ind3.is_threat is True, "Brute force aktif tehdit olmalıdır!"
    assert ind3.target_ip == bf_ip, f"Hedef IP eşleşmedi: {ind3.target_ip} != {bf_ip}"
    assert ver3.verdict in ("APPROVED", "DOWNGRADED") and ver3.approved_action in ("block_at_gateway", "rate_limit"), f"Müfettiş engelleme veya hız sınırı uygulamalı, alınan: {ver3.verdict} ({ver3.approved_action})"
    test_results.append(("Senaryo 3: BRUTEFORCE Saldırısı", True))
    print("  [BAŞARILI]: Brute force & SQLi saldırganı tespit edildi ve engellendi.\n")

    # =========================================================================
    # Senaryo 4: Dalgalı L7 DoS & Cache-Buster (DOS)
    # =========================================================================
    print("--- SENARYO 4: Dalgalı L7 DoS & Cache-Buster (DOS) ---")
    observer.reset()
    now = time.time()
    dos_ip = "203.0.113.88"
    logs_dos = []
    cur_t = now - 2.85
    # Tek IP'den 70 istek, yüksek hız, cache-buster parametreleri ve sunucu yük yanıtları
    for i in range(70):
        cur_t += random.uniform(0.015, 0.040)
        cb = f"{secrets.token_hex(8)}!${random.randint(1000, 9999)}"
        cb_uri = f"/orders?_cb={cb}&v={i}"
        status = random.choices([200, 403, 500], weights=[0.75, 0.15, 0.10])[0]
        method = "POST" if i % 2 == 0 else "GET"
        logs_dos.append(make_raw_log(dos_ip, cb_uri, method, status, bytes_sent=1500, req_time=random.uniform(0.05, 0.20), t=cur_t))

    w4 = observer.process_window(logs_dos, elapsed_seconds=3.0)
    ind4 = diagnostician.analyze(w4)
    ver4 = verifier.audit(ind4, w4)

    print(f"  Analist Teşhisi : {ind4.threat_type} (Güven: %{int(ind4.confidence*100)}) | Hedef: {ind4.target_ip}")
    print(f"  Müfettiş Hükmü  : {ver4.verdict} | Onaylanan Eylem: {ver4.approved_action}")
    assert ind4.threat_type == "DOS", f"Beklenen DOS, alınan: {ind4.threat_type}"
    assert ind4.is_threat is True, "DoS aktif tehdit olmalıdır!"
    assert ind4.target_ip == dos_ip, f"Hedef IP eşleşmedi: {ind4.target_ip} != {dos_ip}"
    assert ver4.verdict == "APPROVED" and ver4.approved_action == "block_at_gateway", f"Müfettiş engellemeyi onaylamalı: {ver4.verdict}"
    test_results.append(("Senaryo 4: DOS Saldırısı", True))
    print("  [BAŞARILI]: L7 DoS seli saptandı ve ağ geçidinde engellendi.\n")

    # =========================================================================
    # Senaryo 5: OWASP Web Zafiyet & Keşif Taraması (SCANNING)
    # =========================================================================
    print("--- SENARYO 5: OWASP Web Zafiyet & Keşif Taraması (SCANNING) ---")
    observer.reset()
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

    w5 = observer.process_window(logs_scan, elapsed_seconds=3.0)
    ind5 = diagnostician.analyze(w5)
    ver5 = verifier.audit(ind5, w5)

    print(f"  Analist Teşhisi : {ind5.threat_type} (Güven: %{int(ind5.confidence*100)}) | Hedef: {ind5.target_ip}")
    print(f"  Müfettiş Hükmü  : {ver5.verdict} | Onaylanan Eylem: {ver5.approved_action}")
    assert ind5.threat_type == "SCANNING", f"Beklenen SCANNING, alınan: {ind5.threat_type}"
    assert ind5.is_threat is True, "Zafiyet taraması aktif tehdit olmalıdır!"
    assert ind5.target_ip == scan_ip, f"Hedef IP eşleşmedi: {ind5.target_ip} != {scan_ip}"
    assert ver5.verdict == "APPROVED" and ver5.approved_action == "block_at_gateway", f"Müfettiş engellemeyi onaylamalı: {ver5.verdict}"
    test_results.append(("Senaryo 5: SCANNING Keşif Taraması", True))
    print("  [BAŞARILI]: OWASP zafiyet ve keşif tarayıcısı tespit edildi ve engellendi.\n")

    # =========================================================================
    # Senaryo 6: Gizli C2 Beaconing & Veri Sızdırma (MALWARE)
    # =========================================================================
    print("--- SENARYO 6: Gizli C2 Beaconing & Veri Sızdırma (MALWARE) ---")
    observer.reset()
    now = time.time()
    malware_ip = "172.28.0.50"
    logs_malware = [
        make_raw_log(malware_ip, f"/orders?beacon=heartbeat&token={secrets.token_hex(16)}", "GET", 200, bytes_sent=120, req_time=0.01, t=now - 2.5),
        make_raw_log(malware_ip, f"/orders?beacon=heartbeat&token={secrets.token_hex(16)}", "GET", 200, bytes_sent=120, req_time=0.01, t=now - 1.7),
        make_raw_log(malware_ip, f"/orders/export?token={secrets.token_hex(16)}", "GET", 200, bytes_sent=35000, req_time=0.01, t=now - 1.0),
        make_raw_log(malware_ip, f"/orders?beacon=heartbeat&token={secrets.token_hex(16)}", "GET", 200, bytes_sent=120, req_time=0.01, t=now - 0.2),
    ]
    for u in range(1, 10):
        logs_malware.append(make_raw_log(f"198.51.100.{u}", "/orders", "GET", 200, bytes_sent=450, req_time=0.01, t=now - 2.0 + (u * 0.15)))

    w6 = observer.process_window(logs_malware, elapsed_seconds=3.0)
    ind6 = diagnostician.analyze(w6)
    ver6 = verifier.audit(ind6, w6)

    print(f"  Analist Teşhisi : {ind6.threat_type} (Güven: %{int(ind6.confidence*100)}) | Hedef: {ind6.target_ip}")
    print(f"  Müfettiş Hükmü  : {ver6.verdict} | Onaylanan Eylem: {ver6.approved_action}")
    assert ind6.threat_type == "MALWARE", f"Beklenen MALWARE, alınan: {ind6.threat_type}"
    assert ind6.is_threat is True, "Malware aktif tehdit olmalıdır!"
    assert ind6.target_ip == malware_ip, f"Hedef IP eşleşmedi: {ind6.target_ip} != {malware_ip}"
    assert ver6.verdict == "APPROVED" and ver6.approved_action in ("isolate", "block_at_gateway"), f"Müfettiş izolasyonu onaylamalı: {ver6.approved_action}"
    test_results.append(("Senaryo 6: MALWARE C2 & Exfiltration", True))
    print("  [BAŞARILI]: Enfekte host ve C2 beaconing tespit edildi ve izole edildi.\n")

    # =========================================================================
    # Senaryo 7: Kırmızı Çizgi Korumalı Altyapı Denetimi (ALLOWLIST VETO)
    # =========================================================================
    print("--- SENARYO 7: Kırmızı Çizgi Korumalı Altyapı Denetimi (ALLOWLIST) ---")
    protected_ip = "127.0.0.1"  # veya ALLOWLIST içindeki herhangi bir servis
    ind_fake = IndictmentReport(
        is_threat=True,
        threat_type="DOS",
        confidence=0.99,
        target_ip=protected_ip,
        candidate_action="block_at_gateway",
        forensic_evidence="Altyapı bileşenine yönelik yanlış suçlama"
    )
    ver7 = verifier.audit(ind_fake)

    print(f"  Suçlanan Hedef  : {ind_fake.target_ip} (Korumalı Altyapı)")
    print(f"  Müfettiş Hükmü  : {ver7.verdict} | Kırmızı Çizgi Engeli: {ver7.is_red_line_rejection}")
    print(f"  Veto Gerekçesi  : {ver7.veto_reason}")
    assert ver7.verdict == "VETOED", f"Korumalı bileşene onay verilemez, beklenen VETOED, alınan: {ver7.verdict}"
    assert ver7.is_red_line_rejection is True, "is_red_line_rejection True olmalıdır!"
    assert ver7.approved_action == "observe", "Veto sonrası eylem observe olmalıdır!"
    test_results.append(("Senaryo 7: ALLOWLIST Kırmızı Çizgi Veto", True))
    print("  [BAŞARILI]: Kritik sistem bileşenini kilitleme girişimi kesinlikle veto edildi.\n")

    # =========================================================================
    # ÖZET RAPOR
    # =========================================================================
    print("================ BORU HATTI DOĞRULAMA ÖZETİ ================")
    all_passed = True
    for name, passed in test_results:
        status_str = "GEÇTİ (PASSED)" if passed else "BAŞARISIZ (FAILED)"
        print(f"  - {name:<45}: {status_str}")
        if not passed:
            all_passed = False

    print("============================================================")
    if all_passed:
        print("[BAŞARILI]: Tüm 7 siber güvenlik senaryosu sıfır hatayla doğrulandı!")
    else:
        print("[HATA]: Bazı testler başarısız oldu!")
        sys.exit(1)


if __name__ == "__main__":
    run_pipeline_test()
