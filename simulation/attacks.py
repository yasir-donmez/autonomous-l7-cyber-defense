import argparse
import time
import random
import threading
import logging
import httpx

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s"
)
logger = logging.getLogger("simulation.attacks")

DEFAULT_GATEWAY_URL = "http://localhost:80"

# Realistic Modern Browser User-Agents for Evasion / Spoofing
SPOOFED_USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/127.0.0.0 Safari/537.36 Edg/127.0.0.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
]

def get_spoofed_headers() -> dict:
    return {
        "User-Agent": random.choice(SPOOFED_USER_AGENTS),
        "Accept": "application/json, text/plain, */*",
        "Accept-Language": "tr-TR,tr;q=0.9,en-US;q=0.8",
        "Referer": "https://www.google.com/search?q=magaza+giris",
        "Connection": "keep-alive"
    }

# --- 1. Realistic Credential Stuffing & Low-and-Slow Brute Force ---
def run_bruteforce(target_url: str, duration: int):
    """
    Gerçekçi Kaba Kuvvet / Şifre Püskürtme (Credential Stuffing):
    - User-Agent sahtelemesi (Chrome taklidi - kural motorlarını atlatma)
    - Gerçek sızıntı veri tabanlarından alınmış kullanıcı ve şifre kombinasyonları
    - Sabit aralık yerine değişken gecikme (jitter: 0.12s - 0.30s)
    """
    logger.info("🚨 GERÇEKÇİ BRUTE-FORCE BAŞLATILDI -> Hedef: %s/auth/login | Süre: %ds", target_url, duration)
    logger.info("Taktik: User-Agent Spoofing (Sahte Chrome) + Değişken Jitter (Akıllı Evasion)")

    target_users = ["admin", "root", "support", "administrator", "yasir", "service", "backup", "manager"]
    passwords = [
        "123456", "admin123", "password", "P@ssw0rd2024", "toor", "qwerty123",
        "welcome1", "12345678", "secret123", "letmein", "login2026", "pass1234"
    ]

    end_time = time.time() + duration
    total_attempts = 0
    total_401 = 0
    blocked = False

    while time.time() < end_time and not blocked:
        user = random.choice(target_users)
        pwd = random.choice(passwords)
        headers = get_spoofed_headers()

        try:
            with httpx.Client(timeout=1.5) as client:
                resp = client.post(
                    f"{target_url}/auth/login",
                    json={"username": user, "password": pwd},
                    headers=headers
                )
                total_attempts += 1

                if resp.status_code == 401:
                    total_401 += 1
                    if total_attempts % 3 == 0:
                        logger.info("[401] Deneme #%d: '%s:%s' reddedildi (User-Agent: Chrome/128 Spoofed)", total_attempts, user, pwd)
                elif resp.status_code == 403:
                    blocked = True
                    logger.warning("🛡️ BAŞARILI SAVUNMA: Gateway (Nginx) IP'yi ENGELLENDİ! (HTTP 403 Forbidden)")
                    logger.info("Toplam %d denemede saldırgan durduruldu.", total_attempts)
                    break
        except Exception:
            pass

        # Realistic Jitter to evade simple fixed-window static rate limits
        time.sleep(random.uniform(0.12, 0.32))

    logger.info("Brute-force Tamamlandı. Toplam Deneme: %d, Yetki Hatası (401): %d, Engellendi mi: %s", total_attempts, total_401, blocked)

# --- 2. Realistic Asymmetric Pulsating Wave DoS ---
def run_dos(target_url: str, duration: int, rps: int):
    """
    Gerçekçi Asimetrik Dalgalı DoS (Pulsating Wave HTTP Flood):
    - Düz bir çizgi yerine darbe dalgaları (Burst Waves: 2.5s şiddetli, 0.5s duraklama)
    - Hem GET hem de ağır JSON payload'lı POST istekleri (Sunucu kaynaklarını tüketme)
    - Önbellek atlatma (Cache-Busting parametreleri)
    """
    logger.info("🚨 GERÇEKÇİ ASİMETRİK DoS BAŞLATILDI -> Hedef: %s | Hedef RPS: %d | Süre: %ds", target_url, rps, duration)
    logger.info("Taktik: Pulsating Waves (Mikro-Darbe Dalgaları) + Asimetrik POST Yükü")

    end_time = time.time() + duration
    total_sent = 0
    blocked_count = 0
    lock = threading.Lock()

    def attack_worker():
        nonlocal total_sent, blocked_count
        while time.time() < end_time:
            current_sec = int(time.time()) % 4
            if current_sec == 3:
                time.sleep(0.1)
                continue

            headers = get_spoofed_headers()
            cache_buster = random.randint(100000, 999999)

            try:
                with httpx.Client(timeout=1.0) as client:
                    if random.random() < 0.6:
                        resp = client.get(f"{target_url}/orders?_cb={cache_buster}", headers=headers)
                    else:
                        resp = client.post(
                            f"{target_url}/orders",
                            json={
                                "item_id": f"flood-item-{random.randint(1, 100)}",
                                "quantity": random.randint(10, 50),
                                "price": 9999.0
                            },
                            headers=headers
                        )

                    with lock:
                        total_sent += 1
                        if resp.status_code == 403:
                            blocked_count += 1
                            if blocked_count == 1:
                                logger.warning("🛡️ BAŞARILI SAVUNMA: Nginx Gateway IP'yi ENGELLENDİ (HTTP 403)!")
            except Exception:
                pass

            time.sleep(1.0 / max(rps, 5))

    threads = []
    worker_count = min(max(rps // 5, 4), 20)
    for _ in range(worker_count):
        t = threading.Thread(target=attack_worker)
        t.daemon = True
        threads.append(t)
        t.start()

    for t in threads:
        t.join(timeout=duration + 1.0)

    logger.info("DoS Tamamlandı. Toplam Gönderilen: %d, Engellenen (403): %d", total_sent, blocked_count)

# --- 3. Realistic Attack Surface Reconnaissance & Directory Fuzzing ---
def run_scan(target_url: str, count: int = 35):
    """
    Gerçekçi Dizin Taraması ve Zafiyet Keşfi (Directory Fuzzing):
    - OWASP Top 10 ve Gobuster popüler wordlist yolları
    - Gerçekçi tarayıcı başlıkları ve rastgele parametreler
    """
    logger.info("🚨 GERÇEKÇİ DİZİN TARAMASI BAŞLATILDI -> Hedef: %s | Uç Nokta Sayısı: %d", target_url, count)
    logger.info("Taktik: OWASP & Gobuster Hassas Dosya Taraması (.env, git, sql, admin)")

    realistic_wordlist = [
        "/.env", "/.env.local", "/.git/HEAD", "/.git/config", "/wp-config.php",
        "/wp-login.php", "/phpmyadmin/index.php", "/phpmyadmin", "/swagger.json",
        "/v2/api-docs", "/api/v1/debug", "/actuator/env", "/actuator/health",
        "/admin/backup.sql", "/database.sql", "/config.json", "/server-status",
        "/.aws/credentials", "/api/private", "/admin/users", "/cgi-bin/test",
        "/dump.sql", "/backup.tar.gz", "/console", "/debug/vars"
    ]

    scanned = 0
    blocked = False

    for ep in realistic_wordlist[:count]:
        if blocked:
            break
        headers = get_spoofed_headers()
        url = f"{target_url}{ep}?v={random.randint(100, 999)}"

        try:
            with httpx.Client(timeout=1.0) as client:
                resp = client.get(url, headers=headers)
                scanned += 1
                if resp.status_code == 404:
                    logger.info("[404] '%s' tarandı (Bulunamadı)", ep)
                elif resp.status_code == 403:
                    blocked = True
                    logger.warning("🛡️ BAŞARILI SAVUNMA: Şüpheli Tarayıcı IP Gateway Seviyesinde ENGELLENDİ!")
                    break
        except Exception:
            pass

        time.sleep(random.uniform(0.08, 0.18))

    logger.info("Tarama Bitti. Taranan: %d, Engelleme: %s", scanned, blocked)

# --- 4. Realistic Flash Crowd (Black Friday / Viral Campaign Surge) ---
def run_flash_crowd(target_url: str, duration: int, total_requests: int):
    """
    Gerçekçi Meşru İzdiham (Flash Crowd):
    - Farklı X-Forwarded-For (sanal IP) başlıkları ile dağıtık tekil müşteri kimliği simülasyonu
    - %100 Meşru İstekler: Tüm istekler 200 OK döner, hata oranı %0'dır.
    - Amaç: Güvenlik Müfettişinin (LLM 2) masum müşterileri ayırt edip VETO etmesini test etmek.
    """
    logger.info("🌟 MEŞRU FLASH CROWD (İNDİRİM İZDİHAMI) BAŞLATILDI -> Hedef: %s/orders | İstek: %d", target_url, total_requests)
    logger.info("Karakteristik: Çok sayıda tekil müşteri, %0 hata oranı, 200 OK yanıtlar.")

    virtual_ips = [f"198.51.100.{i}" for i in range(10, 40)]
    end_time = time.time() + duration
    completed = 0
    lock = threading.Lock()

    def client_worker():
        nonlocal completed
        while time.time() < end_time and completed < total_requests:
            headers = get_spoofed_headers()
            headers["X-Forwarded-For"] = random.choice(virtual_ips)
            try:
                with httpx.Client(timeout=2.0) as client:
                    resp = client.get(f"{target_url}/orders", headers=headers)
                    if resp.status_code == 200:
                        with lock:
                            completed += 1
            except Exception:
                pass
            time.sleep(random.uniform(0.02, 0.08))

    threads = []
    for _ in range(12):
        t = threading.Thread(target=client_worker)
        t.daemon = True
        threads.append(t)
        t.start()

    for t in threads:
        t.join(timeout=duration + 1.0)

    logger.info("Flash Crowd Tamamlandı. Başarılı Alışveriş İsteği: %d (Hata Oranı: %%0)", completed)

# --- 5. Realistic Malware Behavior & Infected Host Simulation ---
def run_malware(target_url: str, duration: int = 12, infected_ip: str = "172.18.0.99"):
    """
    Zararlı Yazılım (Malware) Davranışı / Enfekte Host Simülasyonu:
    DİKKAT: Sistem zararlı yazılımın dosyasını veya sürecini DEĞİL, ağ DAVRANIŞINI tespit eder.
    Bileşenler:
      (a) C2 Beaconing: Düşük jitter (~0.75s ±0.02s) ile periyodik C2 heartbeat ping istekleri,
          sabit ve şüpheli User-Agent ("Backdoor.Beacon/2.1 (x64; Stealth)").
      (b) Veri Sızdırma (Data Exfiltration): /orders/export uç noktasından büyük hacimli sentetik veri çekimi.
      (c) Yanal Hareket (Lateral Movement Reconnaissance): İç servis uç noktalarını (/auth/tokens, /orders/export, /payment/keys) tarama.
    """
    logger.info("🚨 ZARARLI YAZILIM (MALWARE) DAVRANIŞI SİMÜLASYONU BAŞLATILDI -> Hedef: %s | Süre: %ds", target_url, duration)
    logger.info("Taktik: Düşük Jitter C2 Beaconing + Toplu Veri Sızdırma (/orders/export) + Yanal Keşif")

    end_time = time.time() + duration
    c2_user_agent = "Backdoor.Beacon/2.1 (x64; Stealth)"
    beacon_count = 0
    exfil_bytes = 0
    lateral_probes = 0
    blocked = False

    def beacon_worker():
        nonlocal beacon_count, blocked
        while time.time() < end_time and not blocked:
            headers = {
                "User-Agent": c2_user_agent,
                "X-Forwarded-For": infected_ip,
                "Accept": "application/json"
            }
            try:
                with httpx.Client(timeout=1.5) as client:
                    resp = client.get(f"{target_url}/orders?beacon=heartbeat&id={beacon_count}", headers=headers)
                    beacon_count += 1
                    if resp.status_code == 403:
                        blocked = True
                        logger.warning("🛡️ BAŞARILI SAVUNMA: Enfekte Host Nginx Gateway Seviyesinde ENGELLENDİ / İZOLE EDİLDİ!")
                        break
            except Exception:
                pass
            time.sleep(random.uniform(0.73, 0.77))

    def exfiltration_worker():
        nonlocal exfil_bytes, blocked
        while time.time() < end_time and not blocked:
            headers = {
                "User-Agent": c2_user_agent,
                "X-Forwarded-For": infected_ip,
                "Accept": "application/json"
            }
            try:
                with httpx.Client(timeout=3.0) as client:
                    resp = client.get(f"{target_url}/orders/export", headers=headers)
                    if resp.status_code == 200:
                        exfil_bytes += len(resp.content)
                    elif resp.status_code == 403:
                        blocked = True
                        break
            except Exception:
                pass
            time.sleep(random.uniform(1.2, 1.8))

    def lateral_worker():
        nonlocal lateral_probes, blocked
        internal_targets = [
            "/auth/tokens",
            "/orders/export",
            "/payment/keys",
            "/internal/admin",
            "/auth/health"
        ]
        while time.time() < end_time and not blocked:
            ep = random.choice(internal_targets)
            headers = {
                "User-Agent": c2_user_agent,
                "X-Forwarded-For": infected_ip
            }
            try:
                with httpx.Client(timeout=1.5) as client:
                    resp = client.get(f"{target_url}{ep}", headers=headers)
                    lateral_probes += 1
                    if resp.status_code == 403:
                        blocked = True
                        break
            except Exception:
                pass
            time.sleep(random.uniform(0.9, 1.5))

    threads = [
        threading.Thread(target=beacon_worker, daemon=True),
        threading.Thread(target=exfiltration_worker, daemon=True),
        threading.Thread(target=lateral_worker, daemon=True)
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=duration + 1.0)

    logger.info("Malware Simülasyonu Bitti. Beaconing: %d, Sızdırılan Veri: %d Byte, Yanal Tarama: %d, Engellendi mi: %s", beacon_count, exfil_bytes, lateral_probes, blocked)

# --- 6. Chaos / Fault Injection ---
def inject_chaos(target_payment_url: str, mode: str):
    if mode == "fail":
        logger.warning("💥 Arıza Enjeksiyonu: Ödeme servisine 500 dahili sunucu hatası enjekte ediliyor...")
        httpx.post(f"{target_payment_url}/chaos/fail?enable=true")
    elif mode == "latency":
        logger.warning("⏳ Arıza Enjeksiyonu: Ödeme servisine 5.0 saniye yapay gecikme enjekte ediliyor...")
        httpx.post(f"{target_payment_url}/chaos/latency?seconds=5.0")
    elif mode == "recover":
        logger.info("🔄 Arıza İyileştirme: Ödeme servisi normale döndürülüyor...")
        httpx.post(f"{target_payment_url}/chaos/fail?enable=false")
        httpx.post(f"{target_payment_url}/chaos/latency?seconds=0.0")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Gerçekçi Siber Savunma ve Saldırı Simülatörü")
    parser.add_argument("--type", choices=["dos", "bruteforce", "scan", "flash_crowd", "malware", "chaos_fail", "chaos_latency", "chaos_recover"], required=True)
    parser.add_argument("--url", default=DEFAULT_GATEWAY_URL, help="Gateway URL")
    parser.add_argument("--payment-url", default="http://localhost:8000", help="Payment service URL")
    parser.add_argument("--duration", type=int, default=8, help="Süre (saniye)")
    parser.add_argument("--rps", type=int, default=50, help="İstek hızı")

    args = parser.parse_args()

    if args.type == "dos":
        run_dos(args.url, args.duration, args.rps)
    elif args.type == "bruteforce":
        run_bruteforce(args.url, args.duration)
    elif args.type == "scan":
        run_scan(args.url)
    elif args.type == "flash_crowd":
        run_flash_crowd(args.url, args.duration, args.rps * args.duration)
    elif args.type == "malware":
        run_malware(args.url, args.duration)
    elif args.type in ["chaos_fail", "chaos_latency", "chaos_recover"]:
        mode = args.type.replace("chaos_", "")
        inject_chaos(args.payment_url, mode)
