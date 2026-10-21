import random
import time
from locust import HttpUser, task, between, tag

# Authentic Modern Browser User-Agents
REALISTIC_USER_AGENTS = [
    # Chrome 128 on Windows 11
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36",
    # Safari 17.5 on macOS Sonoma
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Safari/605.1.15",
    # Mobile Safari on iPhone 15 Pro (iOS 17.6)
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.6 Mobile/15E148 Safari/604.1",
    # Chrome on Android 14 (Samsung Galaxy S24)
    "Mozilla/5.0 (Linux; Android 14; SM-S928B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/127.0.6533.103 Mobile Safari/537.36",
    # Firefox 130 on Windows 10
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:130.0) Gecko/20100101 Firefox/130.0"
]

def get_browser_headers() -> dict:
    return {
        "User-Agent": random.choice(REALISTIC_USER_AGENTS),
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8",
        "Accept-Language": "tr-TR,tr;q=0.9,en-US;q=0.8,en;q=0.7",
        "Accept-Encoding": "gzip, deflate",
        "Connection": "keep-alive",
        "Referer": "https://e-ticaret.local/vitrin"
    }

# --- Persona 1: Window Shopper (70% of realistic traffic) ---
# Browses the catalog and order feeds, reads item details, realistic think time, leaves without buying.
class WindowShopperUser(HttpUser):
    weight = 7
    wait_time = between(1.5, 4.0)  # Realistic human dwell / reading time

    def on_start(self):
        self.headers = get_browser_headers()

    @task(5)
    def browse_catalog(self):
        self.client.get("/orders", headers=self.headers, name="/orders [Katalog Gezintisi]")

    @task(1)
    def health_ping(self):
        self.client.get("/health", headers=self.headers, name="/health [Sistem Kontrol]")

# --- Persona 2: Active Customer (25% of realistic traffic) ---
# Logs in with valid credentials, browses, adds items to cart, and places legitimate orders.
class ActiveCustomerUser(HttpUser):
    weight = 2
    wait_time = between(1.0, 2.5)
    token = None

    def on_start(self):
        self.headers = get_browser_headers()
        # Log in with legitimate user credentials
        credentials = random.choice([
            {"username": "user1", "password": "pass456"},
            {"username": "yasir", "password": "project2026"}
        ])
        resp = self.client.post("/auth/login", json=credentials, headers=self.headers, name="/auth/login [Meşru Giriş]")
        if resp.status_code == 200:
            self.token = resp.json().get("token")
            self.headers["Authorization"] = f"Bearer {self.token}"

    @task(3)
    def review_orders(self):
        self.client.get("/orders", headers=self.headers, name="/orders [Sipariş İnceleme]")

    @task(2)
    def purchase_product(self):
        products = [
            ("item-laptop-pro", 18500.0),
            ("item-mekanik-klavye", 1250.0),
            ("item-ergonomik-mouse", 650.0),
            ("item-4k-monitor", 9200.0),
            ("item-kablosuz-kulaklik", 2400.0)
        ]
        chosen_prod, price = random.choice(products)
        qty = random.choices([1, 2, 3], weights=[0.8, 0.15, 0.05])[0]

        self.client.post(
            "/orders",
            json={
                "item_id": chosen_prod,
                "quantity": qty,
                "price": price
            },
            headers=self.headers,
            name="/orders [Sipariş Oluşturma]"
        )

# --- Persona 3: Clumsy / Imperfect User (5% natural noise) ---
# Simulates natural human mistakes: occasionally enters an incorrect password or visits an outdated link.
# This produces the realistic 1-2% baseline noise in production web applications.
class ImperfectCustomerUser(HttpUser):
    weight = 1
    wait_time = between(2.0, 5.0)

    def on_start(self):
        self.headers = get_browser_headers()

    @task(3)
    def browse_normally(self):
        self.client.get("/orders", headers=self.headers, name="/orders [Gezinti]")

    @task(1)
    def accidental_typo_login(self):
        # 1-time accidental password typo before typing the right one
        self.client.post(
            "/auth/login",
            json={"username": "user1", "password": "wrong_pass_typo"},
            headers=self.headers,
            name="/auth/login [Hatalı Şifre Denemesi - Doğal Gürültü]"
        )

    @task(1)
    def visit_stale_link(self):
        # Requesting a non-existent outdated product link (natural 404 noise)
        self.client.get(
            f"/orders/outdated-item-{random.randint(100, 999)}",
            headers=self.headers,
            name="/orders/outdated [Eski Link 404 - Doğal Gürültü]"
        )
