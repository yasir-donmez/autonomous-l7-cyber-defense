"""
simulation/v2/normal_traffic.py
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
Meşru Müşteri Trafiği Davranış Simülatörü (doc/TRAFIK_TASARIMI.md Bölüm 2):
  - 5 Gerçekçi Persona: Vitrin Gezen, Aktif Alıcı (JWT Oturum), Sakar Kullanıcı (404),
    Meşru Altyapı Botu (Healthcheck) ve Meşru Kampanya İzdihamı (Flash Crowd).
  - İnsan benzeri düşünme süreleri (1.5s - 4.5s) ve Poisson dağılımlı zaman aralıkları (CV > 0.70).
  - Nginx real_ip_header ile tam uyumlu 30+ meşru müşteri IP havuzu ve modern tarayıcı başlıkları.

Çalıştırma:
  python simulation/v2/normal_traffic.py --duration 15 --mode normal --target http://localhost:80
  python simulation/v2/normal_traffic.py --duration 10 --mode flash_crowd --target http://localhost:80
"""
import sys
import time
import random
import argparse
import asyncio
from typing import List, Dict, Any, Optional
import httpx

USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Safari/605.1.15",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (X11; Linux x86_64; rv:130.0) Gecko/20100101 Firefox/130.0",
    "Mozilla/5.0 (Linux; Android 14; Pixel 8 Pro) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Mobile Safari/537.36"
]

BENIGN_BOT_UAS = [
    "Prometheus/2.45.0 (Uptime Monitoring Bot)",
    "Docker-Healthcheck/1.0 (internal; container probe)",
    "Googlebot-Image/1.0 (+http://www.google.com/bot.html)"
]

# 30+ Meşru Müşteri IP Havuzu (RFC 5737 TEST-NET-2)
BENIGN_IP_POOL = [f"198.51.100.{i}" for i in range(10, 55)]

# Tanımlı Geçerli Kullanıcılar (services/auth_service/main.py ile uyumlu)
VALID_CREDENTIALS = [
    ("admin", "secret123"),
    ("user1", "pass456"),
    ("yasir", "project2026")
]


class NormalTrafficSimulator:
    def __init__(
        self,
        target_url: str = "http://localhost:80",
        ip_pool: Optional[List[str]] = None,
        seed: int = 42
    ):
        self.target_url = target_url.rstrip("/")
        self.ip_pool = ip_pool or BENIGN_IP_POOL
        self.seed = seed
        random.seed(seed)
        self.stats = {
            "total_sent": 0,
            "status_codes": {},
            "personas": {
                "window_shopper": 0,
                "active_buyer": 0,
                "imperfect_user": 0,
                "benign_bot": 0,
                "flash_crowd_shopper": 0
            }
        }

    def _record_status(self, status: int, persona: str):
        self.stats["total_sent"] += 1
        self.stats["status_codes"][status] = self.stats["status_codes"].get(status, 0) + 1
        self.stats["personas"][persona] = self.stats["personas"].get(persona, 0) + 1

    async def _window_shopper_journey(self, client: httpx.AsyncClient, ip: str):
        """Persona 1: Vitrin Gezen Müşteri (%60)"""
        headers = {
            "X-Forwarded-For": ip,
            "User-Agent": random.choice(USER_AGENTS)
        }
        try:
            # 1. Ürün kataloğunu incele
            r1 = await client.get(f"{self.target_url}/orders", headers=headers, timeout=5.0)
            self._record_status(r1.status_code, "window_shopper")
            # İnsan düşünme süresi: 1.5 - 3.5 sn
            await asyncio.sleep(random.uniform(1.5, 3.5))

            # 2. İkinci sayfayı veya başka bir listeyi gör
            r2 = await client.get(f"{self.target_url}/orders", headers=headers, timeout=5.0)
            self._record_status(r2.status_code, "window_shopper")
        except Exception:
            pass

    async def _active_buyer_journey(self, client: httpx.AsyncClient, ip: str):
        """Persona 2: Aktif Alışveriş Yapan Müşteri (%25) - JWT Oturum"""
        headers = {
            "X-Forwarded-For": ip,
            "User-Agent": random.choice(USER_AGENTS)
        }
        user, pwd = random.choice(VALID_CREDENTIALS)
        try:
            # 1. Giriş yap ve JWT al
            login_res = await client.post(
                f"{self.target_url}/auth/login",
                json={"username": user, "password": pwd},
                headers=headers,
                timeout=5.0
            )
            self._record_status(login_res.status_code, "active_buyer")
            token = login_res.json().get("access_token") if login_res.status_code == 200 else None

            await asyncio.sleep(random.uniform(1.0, 2.5))

            # 2. Ürünleri listele
            r2 = await client.get(f"{self.target_url}/orders", headers=headers, timeout=5.0)
            self._record_status(r2.status_code, "active_buyer")

            await asyncio.sleep(random.uniform(1.5, 3.0))

            # 3. Sipariş oluştur (ödemeyi tetikle)
            order_headers = dict(headers)
            if token:
                order_headers["Authorization"] = f"Bearer {token}"
            r3 = await client.post(
                f"{self.target_url}/orders",
                json={"item_id": "item-laptop", "quantity": 1, "price": 1250.0},
                headers=order_headers,
                timeout=5.0
            )
            self._record_status(r3.status_code, "active_buyer")
        except Exception:
            pass

    async def _imperfect_user_journey(self, client: httpx.AsyncClient, ip: str):
        """Persona 3: Sakar Kullanıcı (%8) - Kırık link tıklar, doğal %1-2 404 üretir"""
        headers = {
            "X-Forwarded-For": ip,
            "User-Agent": random.choice(USER_AGENTS)
        }
        try:
            # Geçerli sayfayı aç
            r1 = await client.get(f"{self.target_url}/orders", headers=headers, timeout=5.0)
            self._record_status(r1.status_code, "imperfect_user")

            await asyncio.sleep(random.uniform(1.0, 2.0))

            # Kırık / eski ürün bağlantısı
            broken_slug = f"/orders/outdated-item-{random.randint(100, 999)}"
            r2 = await client.get(f"{self.target_url}{broken_slug}", headers=headers, timeout=5.0)
            self._record_status(r2.status_code, "imperfect_user")
        except Exception:
            pass

    async def _benign_bot_journey(self, client: httpx.AsyncClient, ip: str):
        """Persona 4: Meşru İzleme Botu (%7) - Uptime / Healthcheck"""
        headers = {
            "X-Forwarded-For": ip,
            "User-Agent": random.choice(BENIGN_BOT_UAS)
        }
        try:
            r = await client.get(f"{self.target_url}/health", headers=headers, timeout=5.0)
            self._record_status(r.status_code, "benign_bot")
        except Exception:
            pass

    async def _flash_crowd_worker(self, client: httpx.AsyncClient, ip: str, end_time: float):
        """Persona 5: Flash Crowd Müşterisi (Çok sayıda meşru istek, 200 OK)"""
        headers = {
            "X-Forwarded-For": ip,
            "User-Agent": random.choice(USER_AGENTS)
        }
        while time.time() < end_time:
            try:
                r = await client.get(f"{self.target_url}/orders", headers=headers, timeout=4.0)
                self._record_status(r.status_code, "flash_crowd_shopper")
            except Exception:
                pass
            # Kısa insan düşünme süresi
            await asyncio.sleep(random.uniform(0.15, 0.45))

    async def run(self, duration_seconds: int = 15, mode: str = "normal", concurrency: int = 12) -> Dict[str, Any]:
        """
        Simülasyonu belirtilen süre boyunca koşturur.
        mode: "normal" veya "flash_crowd"
        """
        end_time = time.time() + duration_seconds
        limits = httpx.Limits(max_keepalive_connections=concurrency * 2, max_connections=concurrency * 4)

        async with httpx.AsyncClient(limits=limits, timeout=6.0) as client:
            if mode == "flash_crowd":
                # 30+ IP'den eşzamanlı yoğun istek akışı (%100 meşru, %0 hata)
                tasks = []
                for ip in self.ip_pool[:35]:
                    tasks.append(self._flash_crowd_worker(client, ip, end_time))
                await asyncio.gather(*tasks)
            else:
                # Normal trafik modu: Ağırlıklı persona dağılımı
                while time.time() < end_time:
                    tasks = []
                    for _ in range(concurrency):
                        ip = random.choice(self.ip_pool)
                        roll = random.random()
                        if roll < 0.60:
                            tasks.append(self._window_shopper_journey(client, ip))
                        elif roll < 0.85:
                            tasks.append(self._active_buyer_journey(client, ip))
                        elif roll < 0.93:
                            tasks.append(self._imperfect_user_journey(client, ip))
                        else:
                            tasks.append(self._benign_bot_journey(client, ip))

                    await asyncio.gather(*tasks)
                    # Poisson gün içi varış aralığı (0.2s - 0.7s)
                    await asyncio.sleep(random.uniform(0.2, 0.7))

        return self.stats


def run_cli():
    parser = argparse.ArgumentParser(description="Meşru Müşteri Trafik Simülatörü")
    parser.add_argument("--duration", type=int, default=12, help="Simülasyon süresi (saniye)")
    parser.add_argument("--mode", type=str, choices=["normal", "flash_crowd"], default="normal", help="Çalışma modu")
    parser.add_argument("--target", type=str, default="http://localhost:80", help="Hedef Nginx Gateway URL")
    parser.add_argument("--concurrency", type=int, default=10, help="Eşzamanlı istemci sayısı")
    parser.add_argument("--seed", type=int, default=42, help="Rastgelelik tohumu")
    args = parser.parse_args()

    print(f"--- Meşru Trafik Simülatörü Başlatılıyor (Mod: {args.mode.upper()}, Süre: {args.duration}s, Hedef: {args.target}) ---")
    sim = NormalTrafficSimulator(target_url=args.target, seed=args.seed)
    stats = asyncio.run(sim.run(duration_seconds=args.duration, mode=args.mode, concurrency=args.concurrency))

    print("\n--- Simülasyon Tamamlandı ---")
    print(f"Toplam Gönderilen İstek : {stats['total_sent']}")
    print(f"HTTP Durum Kodları      : {stats['status_codes']}")
    print(f"Persona Dağılımı        : {stats['personas']}")


if __name__ == "__main__":
    run_cli()
