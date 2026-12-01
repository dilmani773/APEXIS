"""
Normal traffic simulation for the APEXIS testbed.

Run:
    pip install locust --break-system-packages
    locust -f locustfile.py --host http://localhost:9000

Then open http://localhost:8089, set number of users (e.g. 20) and
spawn rate (e.g. 2/sec), and start. Let it run for 20-30 minutes to
build up a realistic volume of normal traffic.
"""

import random
from locust import HttpUser, task, between


class NormalUser(HttpUser):
    wait_time = between(1, 5)

    def on_start(self):
        self.user_num = random.randint(1, 20)
        self.email = f"user{self.user_num}@example.com"
        self.session_id = f"sess_normal_{self.user_num}_{random.randint(1000,9999)}"
        self.token = None
        self.headers = {"X-Session-Id": self.session_id, "X-Country-Code": "US"}
        # log in once per simulated session
        r = self.client.post("/auth/login", json={
            "email": self.email, "password": "correcthorsebatterystaple"
        }, headers=self.headers)
        if r.status_code == 200:
            self.token = r.json().get("token")

    def auth_headers(self):
        h = dict(self.headers)
        if self.token:
            h["Authorization"] = f"Bearer {self.token}"
        return h

    @task(5)
    def browse_products(self):
        self.client.get("/products", headers=self.headers)

    @task(3)
    def check_me(self):
        self.client.get("/auth/me", headers=self.auth_headers())

    @task(1)
    def health_check(self):
        self.client.get("/health", headers=self.headers)