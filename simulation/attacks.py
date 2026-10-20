import argparse
import time
import random
import sys
import threading
import httpx

DEFAULT_GATEWAY_URL = "http://localhost:80"

def run_dos(target_url: str, duration: int, rps: int):
    print(f"[!] DoS Saldırısı Başlatılıyor -> Hedef: {target_url}/orders | Hız: {rps} req/s | Süre: {duration}s")
    end_time = time.time() + duration
    total_sent = 0
    blocked_count = 0

    interval = 1.0 / max(rps, 1)

    while time.time() < end_time:
        start_req = time.time()
        try:
            with httpx.Client(timeout=1.0) as client:
                resp = client.get(f"{target_url}/orders")
                total_sent += 1
                if resp.status_code == 403:
                    blocked_count += 1
                    print(f"[*] Gateway Tarafından ENGELLENDİ (HTTP 403) - Toplam Engellenen: {blocked_count}")
        except Exception:
            pass

        sleep_time = interval - (time.time() - start_req)
        if sleep_time > 0:
            time.sleep(sleep_time)

    print(f"[+] DoS Tamamlandı. Gönderilen: {total_sent}, Engellenen (403): {blocked_count}")

def run_bruteforce(target_url: str, duration: int):
    print(f"[!] Brute-Force Saldırısı Başlatılıyor -> Hedef: {target_url}/auth/login | Süre: {duration}s")
    end_time = time.time() + duration
    passwords = ["123456", "admin", "password", "qwerty", "letmein", "toor", "pass123", "wrongpass!"]
    total_fails = 0
    blocked = 0

    while time.time() < end_time:
        pwd = random.choice(passwords)
        try:
            with httpx.Client(timeout=1.0) as client:
                resp = client.post(
                    f"{target_url}/auth/login",
                    json={"username": "admin", "password": pwd}
                )
                if resp.status_code == 401:
                    total_fails += 1
                elif resp.status_code == 403:
                    blocked += 1
                    print(f"[*] IP ENGELLENDİ (HTTP 403)! Brute-force durduruldu.")
                    break
        except Exception:
            pass
        time.sleep(0.05)

    print(f"[+] Brute-force Bitti. Başarısız Deneme: {total_fails}, Engellenme Durumu: {blocked > 0}")

def run_scan(target_url: str, count: int = 30):
    print(f"[!] Endpoint Tarama Saldırısı Başlatılıyor -> Hedef: {target_url} | Toplam Endpoint: {count}")
    junk_endpoints = [
        "/admin", "/admin/login", "/phpmyadmin", "/wp-login.php", "/.env",
        "/config.json", "/backup.sql", "/api/v2/secret", "/server-status",
        "/metrics", "/hidden", "/debug", "/shell", "/cgi-bin/test", "/console"
    ]
    scanned = 0
    blocked = 0

    for _ in range(count):
        ep = random.choice(junk_endpoints) + f"?test={random.randint(100, 999)}"
        try:
            with httpx.Client(timeout=1.0) as client:
                resp = client.get(f"{target_url}{ep}")
                scanned += 1
                if resp.status_code == 403:
                    blocked += 1
                    print(f"[*] Tarayıcı IP Gateway Tarafından ENGELLENDİ!")
                    break
        except Exception:
            pass
        time.sleep(0.08)

    print(f"[+] Tarama Tamamlandı. Taranan: {scanned}, Engelleme: {blocked > 0}")

def run_flash_crowd(target_url: str, duration: int, total_requests: int):
    print(f"[!] FLASH CROWD (Meşru Yoğunluk) Başlatılıyor -> Hedef: {target_url}/orders | Toplam: {total_requests}")
    end_time = time.time() + duration
    completed = 0

    while time.time() < end_time and completed < total_requests:
        try:
            with httpx.Client(timeout=2.0) as client:
                # Simulating legitimate orders
                resp = client.get(f"{target_url}/orders")
                if resp.status_code == 200:
                    completed += 1
        except Exception:
            pass
        time.sleep(0.01)

    print(f"[+] Flash Crowd Senaryosu Bitti. Tamamlanan Meşru İstek: {completed}")

def inject_chaos(target_payment_url: str, mode: str):
    if mode == "fail":
        print(f"[!] Arıza Enjeksiyonu: Ödeme servisine 500 hatası enjekte ediliyor...")
        httpx.post(f"{target_payment_url}/chaos/fail?enable=true")
    elif mode == "latency":
        print(f"[!] Arıza Enjeksiyonu: Ödeme servisine 5 sn gecikme enjekte ediliyor...")
        httpx.post(f"{target_payment_url}/chaos/latency?seconds=5.0")
    elif mode == "recover":
        print(f"[+] Arıza İyileştirme: Ödeme servisi normale döndürülüyor...")
        httpx.post(f"{target_payment_url}/chaos/fail?enable=false")
        httpx.post(f"{target_payment_url}/chaos/latency?seconds=0.0")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Trafik ve Saldırı Simülatörü")
    parser.add_argument("--type", choices=["dos", "bruteforce", "scan", "flash_crowd", "chaos_fail", "chaos_latency", "chaos_recover"], required=True)
    parser.add_argument("--url", default=DEFAULT_GATEWAY_URL, help="Gateway URL")
    parser.add_argument("--payment-url", default="http://localhost:8000", help="Payment service direct URL for chaos")
    parser.add_argument("--duration", type=int, default=10, help="Süre (saniye)")
    parser.add_argument("--rps", type=int, default=40, help="İstek hızı")

    args = parser.parse_args()

    if args.type == "dos":
        run_dos(args.url, args.duration, args.rps)
    elif args.type == "bruteforce":
        run_bruteforce(args.url, args.duration)
    elif args.type == "scan":
        run_scan(args.url)
    elif args.type == "flash_crowd":
        run_flash_crowd(args.url, args.duration, args.rps * args.duration)
    elif args.type in ["chaos_fail", "chaos_latency", "chaos_recover"]:
        mode = args.type.replace("chaos_", "")
        inject_chaos(args.payment_url, mode)
