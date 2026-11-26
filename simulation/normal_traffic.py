"""
simulation/normal_traffic.py
~~~~~~~~~~~~~~~~~~~~~~~~~~~~
Meşru Müşteri Trafiği Davranış Simülatörü (doc/TRAFIK_VE_SALDIRI_KURGUSU.md Bölüm 3):
  - NORMAL modda 4 gerçekçi persona:
      1. catalog_browser (%55): Kataloğu gezer, gerçekçi düşünme süresiyle birden fazla sayfa açar.
      2. authenticated_buyer (%25): /auth/login (JWT) -> GET /orders -> POST /orders akışı.
      3. imperfect_customer (%13): Kırık/eski ürün linki (nadir 404) + şifre yazım hatası (nadir 401 -> başarılı giriş).
      4. health_monitor (%7): Altyapı izleme botları (GET /health).
  - FLASH_CROWD modunda 35-40 bağımsız IP ile karışık kampanya izdihamı (yüksek toplam RPS,
    düşük tekil IP payı < %5, düşük hata oranı).
  - Bağımsız oturum işçileri ve gerçekçi Poisson/Üstel varış aralıkları (random.expovariate).
"""
import time
import random
import argparse
import asyncio
from typing import List, Dict, Any, Optional, Tuple
import httpx

from simulation.config import BENIGN_IP_POOL

USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Safari/605.1.15",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (X11; Linux x86_64; rv:130.0) Gecko/20100101 Firefox/130.0",
    "Mozilla/5.0 (Linux; Android 14; Pixel 8 Pro) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Mobile Safari/537.36",
]

HEALTH_MONITOR_UAS = [
    "Prometheus/2.45.0 (Uptime Monitoring Bot)",
    "Docker-Healthcheck/1.0 (internal; container probe)",
    "UptimeRobot/2.0 (http://www.uptimerobot.com/)",
]

VALID_CREDENTIALS: List[Tuple[str, str]] = [
    ("admin", "secret123"),
    ("user1", "pass456"),
    ("yasir", "project2026"),
]

CATALOG_CATEGORIES = ["electronics", "accessories", "monitors", "audio", "peripherals"]
CATALOG_ITEMS = [
    ("item-laptop", 1250.0),
    ("item-keyboard", 89.9),
    ("item-monitor", 420.0),
    ("item-headset", 145.0),
    ("item-mouse", 59.5),
]


class NormalTrafficSimulator:
    """Bağımsız Poisson oturum işçileriyle meşru trafik ve flash crowd üreteci."""

    def __init__(
        self,
        target_url: str = "http://localhost:80",
        ip_pool: Optional[List[str]] = None,
        seed: int = 42,
    ):
        self.target_url = target_url.rstrip("/")
        self.ip_pool = list(ip_pool) if ip_pool else list(BENIGN_IP_POOL)
        self.seed = seed
        self.rng = random.Random(seed)
        self.stats: Dict[str, Any] = {
            "total_sent": 0,
            "errors": 0,
            "status_codes": {},
            "personas": {
                "catalog_browser": 0,
                "authenticated_buyer": 0,
                "imperfect_customer": 0,
                "health_monitor": 0,
                "flash_crowd_shopper": 0,
            },
        }

    def _poisson_delay(self, mean_sec: float, min_sec: float = 0.15, max_sec: float = 4.5) -> float:
        """Üstel (Poisson varışlar arası) bekleme süresi üretir."""
        val = self.rng.expovariate(1.0 / max(mean_sec, 0.05))
        return max(min_sec, min(val, max_sec))

    def _record_status(self, status: int, persona: str) -> None:
        self.stats["total_sent"] += 1
        self.stats["status_codes"][status] = self.stats["status_codes"].get(status, 0) + 1
        self.stats["personas"][persona] = self.stats["personas"].get(persona, 0) + 1

    def _headers_for(self, ip: str, ua: Optional[str] = None) -> Dict[str, str]:
        return {
            "X-Forwarded-For": ip,
            "User-Agent": ua or self.rng.choice(USER_AGENTS),
        }

    async def _catalog_browser_journey(self, client: httpx.AsyncClient, ip: str, persona: str = "catalog_browser") -> None:
        """Persona 1: Katalog gezintisi (%55) -> GET /orders + sayfalama/filtre."""
        headers = self._headers_for(ip)
        try:
            page = self.rng.randint(1, 5)
            cat = self.rng.choice(CATALOG_CATEGORIES)
            r1 = await client.get(f"{self.target_url}/orders?page={page}&category={cat}", headers=headers, timeout=5.0)
            self._record_status(r1.status_code, persona)

            await asyncio.sleep(self._poisson_delay(mean_sec=1.8, min_sec=0.5, max_sec=4.0))

            r2 = await client.get(f"{self.target_url}/orders?page={page + 1}&category={cat}", headers=headers, timeout=5.0)
            self._record_status(r2.status_code, persona)
        except Exception:
            self.stats["errors"] += 1

    async def _authenticated_buyer_journey(self, client: httpx.AsyncClient, ip: str, persona: str = "authenticated_buyer") -> None:
        """Persona 2: Aktif alıcı (%25) -> JWT login -> GET /orders -> POST /orders."""
        headers = self._headers_for(ip)
        user, pwd = self.rng.choice(VALID_CREDENTIALS)
        try:
            login_res = await client.post(
                f"{self.target_url}/auth/login",
                json={"username": user, "password": pwd},
                headers=headers,
                timeout=5.0,
            )
            self._record_status(login_res.status_code, persona)
            login_data = login_res.json() if login_res.status_code == 200 else {}
            token = login_data.get("token") or login_data.get("access_token")

            await asyncio.sleep(self._poisson_delay(mean_sec=1.1, min_sec=0.35, max_sec=2.5))

            r2 = await client.get(f"{self.target_url}/orders", headers=headers, timeout=5.0)
            self._record_status(r2.status_code, persona)

            await asyncio.sleep(self._poisson_delay(mean_sec=1.4, min_sec=0.4, max_sec=3.0))

            order_headers = dict(headers)
            if token:
                order_headers["Authorization"] = f"Bearer {token}"
            item_id, unit_price = self.rng.choice(CATALOG_ITEMS)
            qty = self.rng.randint(1, 3)
            r3 = await client.post(
                f"{self.target_url}/orders",
                json={"item_id": item_id, "quantity": qty, "price": unit_price},
                headers=order_headers,
                timeout=5.0,
            )
            self._record_status(r3.status_code, persona)
        except Exception:
            self.stats["errors"] += 1

    async def _imperfect_customer_journey(self, client: httpx.AsyncClient, ip: str, persona: str = "imperfect_customer") -> None:
        """
        Persona 3: İnsan hataları (%13)
          - ~%54 ihtimalle eski/kırık ürün linkine tıklar (nadir 404).
          - ~%46 ihtimalle şifresini 1-2 kez yanlış yazar (nadir 401), ardından doğru giriş yapar.
        """
        headers = self._headers_for(ip)
        try:
            if self.rng.random() < (7.0 / 13.0):
                r1 = await client.get(f"{self.target_url}/orders", headers=headers, timeout=5.0)
                self._record_status(r1.status_code, persona)
                await asyncio.sleep(self._poisson_delay(mean_sec=1.0, min_sec=0.3, max_sec=2.2))

                broken_slug = f"/orders/item-{self.rng.randint(1000, 9999)}"
                r2 = await client.get(f"{self.target_url}{broken_slug}", headers=headers, timeout=5.0)
                self._record_status(r2.status_code, persona)
            else:
                user, correct_pwd = self.rng.choice(VALID_CREDENTIALS)
                typo_attempts = self.rng.choice([1, 1, 2])
                for _ in range(typo_attempts):
                    r_bad = await client.post(
                        f"{self.target_url}/auth/login",
                        json={"username": user, "password": f"{correct_pwd}_typo"},
                        headers=headers,
                        timeout=5.0,
                    )
                    self._record_status(r_bad.status_code, persona)
                    await asyncio.sleep(self._poisson_delay(mean_sec=0.9, min_sec=0.4, max_sec=2.0))

                r_ok = await client.post(
                    f"{self.target_url}/auth/login",
                    json={"username": user, "password": correct_pwd},
                    headers=headers,
                    timeout=5.0,
                )
                self._record_status(r_ok.status_code, persona)
                await asyncio.sleep(self._poisson_delay(mean_sec=0.8, min_sec=0.25, max_sec=1.8))

                r_orders = await client.get(f"{self.target_url}/orders", headers=headers, timeout=5.0)
                self._record_status(r_orders.status_code, persona)
        except Exception:
            self.stats["errors"] += 1

    async def _health_monitor_journey(self, client: httpx.AsyncClient, ip: str) -> None:
        """Persona 4: Altyapı izleme botu (%7) -> GET /health."""
        headers = self._headers_for(ip, ua=self.rng.choice(HEALTH_MONITOR_UAS))
        try:
            r = await client.get(f"{self.target_url}/health", headers=headers, timeout=5.0)
            self._record_status(r.status_code, "health_monitor")
        except Exception:
            self.stats["errors"] += 1

    async def _normal_worker(self, client: httpx.AsyncClient, end_time: float) -> None:
        """Bağımsız normal oturum işçisi (batch senkronizasyonu olmadan sürekli akar)."""
        while time.time() < end_time:
            ip = self.rng.choice(self.ip_pool)
            roll = self.rng.random()
            if roll < 0.55:
                await self._catalog_browser_journey(client, ip)
            elif roll < 0.80:
                await self._authenticated_buyer_journey(client, ip)
            elif roll < 0.93:
                await self._imperfect_customer_journey(client, ip)
            else:
                await self._health_monitor_journey(client, ip)

            await asyncio.sleep(self._poisson_delay(mean_sec=0.7, min_sec=0.1, max_sec=2.5))

    async def _flash_crowd_worker(self, client: httpx.AsyncClient, ip: str, end_time: float) -> None:
        """
        Flash Crowd işçisi: Kampanya izdihamı.
          - ~%75 hızlı katalog/kampanya sayfası (GET /orders?campaign=flash2026)
          - ~%20 giriş + sipariş (POST /auth/login + POST /orders)
          - ~%5 nadir insan hatası (< %2 toplam hata oranı)
        """
        while time.time() < end_time:
            roll = self.rng.random()
            try:
                if roll < 0.75:
                    headers = self._headers_for(ip)
                    page = self.rng.randint(1, 3)
                    r = await client.get(f"{self.target_url}/orders?campaign=flash2026&page={page}", headers=headers, timeout=4.0)
                    self._record_status(r.status_code, "flash_crowd_shopper")
                elif roll < 0.95:
                    await self._authenticated_buyer_journey(client, ip, persona="flash_crowd_shopper")
                else:
                    headers = self._headers_for(ip)
                    r = await client.get(f"{self.target_url}/orders/item-{self.rng.randint(1000, 9999)}", headers=headers, timeout=4.0)
                    self._record_status(r.status_code, "flash_crowd_shopper")
            except Exception:
                self.stats["errors"] += 1

            await asyncio.sleep(self._poisson_delay(mean_sec=0.35, min_sec=0.12, max_sec=1.0))

    async def run(self, duration_seconds: int = 15, mode: str = "normal", concurrency: int = 10) -> Dict[str, Any]:
        """
        Simülasyonu belirtilen süre boyunca koşturur.
        mode: "normal" veya "flash_crowd"
        """
        end_time = time.time() + duration_seconds
        max_conn = max(concurrency * 3, 20)
        limits = httpx.Limits(max_keepalive_connections=max_conn, max_connections=max_conn * 2)

        async with httpx.AsyncClient(limits=limits, timeout=6.0) as client:
            if mode == "flash_crowd":
                fc_ips = self.ip_pool[: max(35, min(len(self.ip_pool), concurrency))]
                tasks = [self._flash_crowd_worker(client, ip, end_time) for ip in fc_ips]
                await asyncio.gather(*tasks)
            else:
                tasks = [self._normal_worker(client, end_time) for _ in range(max(1, concurrency))]
                await asyncio.gather(*tasks)

        return self.stats


def run_cli() -> None:
    parser = argparse.ArgumentParser(description="Meşru Müşteri Trafik Simülatörü")
    parser.add_argument("--duration", type=int, default=12, help="Simülasyon süresi (saniye)")
    parser.add_argument("--mode", type=str, choices=["normal", "flash_crowd"], default="normal", help="Çalışma modu")
    parser.add_argument("--target", type=str, default="http://localhost:80", help="Hedef Nginx Gateway URL")
    parser.add_argument("--concurrency", type=int, default=10, help="Eşzamanlı oturum işçisi sayısı")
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
