"""
Normal traffic for the APEXIS testbed, v2.
Fix: every simulated person gets their own IP and a slow, human pace, so
normal traffic looks like many different visitors and not one flooding client.

Run (same as before):
    locust -f locustfile_v2.py --host http://localhost:9000
In the Locust page use 150 users, spawn rate 5, run time 30m.
The browser-like User-Agent also matters: Locust's default "python-requests"
agent is flagged as a bot by the bot-agent feature.
"""
import itertools
import random
from locust import HttpUser, task, between

_counter = itertools.count(1)
N_ACCOUNTS = 200   # testbed_api.py must have accounts user1..user200


def public_ip_for(n):
    """Same account number always gets the same public-looking IP."""
    rng = random.Random(n)
    return f"{rng.choice([24, 37, 62, 78, 82, 95, 112, 124, 175, 203])}.{rng.randint(0, 255)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}"


class NormalUser(HttpUser):
    wait_time = between(8, 40)          # slower, closer to a real person

    def on_start(self):
        self.user_num = (next(_counter) - 1) % N_ACCOUNTS + 1   # one account per simulated person
        self.email = f"user{self.user_num}@example.com"
        self.ip = public_ip_for(self.user_num)    # one stable IP per account
        self.session_id = f"sess_normal_{self.user_num}_{random.randint(1000, 9999)}"
        self.token = None
        self.headers = {"X-Session-Id": self.session_id, "X-Country-Code": "US",
                        "X-Forwarded-For": self.ip,
                        "User-Agent": random.choice([
                            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/124.0",
                            "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4) AppleWebKit/605.1.15 Safari/17.4",
                            "Mozilla/5.0 (X11; Linux x86_64; rv:125.0) Gecko/20100101 Firefox/125.0"])}
        r = self.client.post("/auth/login", json={
            "email": self.email, "password": "correcthorsebatterystaple"}, headers=self.headers)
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
