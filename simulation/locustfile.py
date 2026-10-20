import random
from locust import HttpUser, task, between

class LegitimateCustomer(HttpUser):
    wait_time = between(0.5, 2.0)
    token = None

    def on_start(self):
        # Initial login attempt with valid credentials
        resp = self.client.post("/auth/login", json={"username": "user1", "password": "pass456"})
        if resp.status_code == 200:
            self.token = resp.json().get("token")

    @task(3)
    def browse_and_view_orders(self):
        self.client.get("/orders")

    @task(2)
    def create_legitimate_order(self):
        items = ["item-laptop", "item-mouse", "item-keyboard", "item-monitor", "item-headset"]
        item = random.choice(items)
        qty = random.randint(1, 3)
        price = random.choice([150.0, 300.0, 750.0, 1200.0])
        
        self.client.post(
            "/orders",
            json={
                "item_id": item,
                "quantity": qty,
                "price": price
            }
        )

    @task(1)
    def check_health(self):
        self.client.get("/health")
