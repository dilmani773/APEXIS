"""
Normal traffic for the APEXIS testbed, v3 (Round 4).

Changes from v2, each fixing a problem found in Round 3:
  1. Users log in again every few requests and start a NEW session, the
     way people come back to a site. In v2 each user had one session for
     the whole run, so per-user history features (usual IP, usual country)
     never had the 3 past sessions they need.
  2. Each account has 1-2 usual IPs (home, phone) and a home country.
     About 5% of accounts live outside the US, and about 3% of sessions
     use a new IP (travel, new wifi). In v2 every normal row was "US" from
     one IP, so "not US" or "new IP" could only ever mean attack.
  3. About 10% of clients are "good bots": partner integrations that poll
     /products and /health with a script user agent. In v2 only attacks
     used script user agents, which made is_bot_ua a hidden attack label.

Run (PowerShell, from the testbed folder, with testbed_api running):
    locust -f locustfile_v3.py --host http://localhost:9000 --headless -u 150 -r 5 -t 30m
"""
import itertools
import random
from locust import HttpUser, task, between

_counter = itertools.count(1)       # normal accounts: user1, user2, ...
_bot_counter = itertools.count(1)   # good bots are not accounts
N_ACCOUNTS = 200   # testbed_api.py has accounts user1..user200
NOVEL_IP_PROB = 0.03

BROWSERS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/124.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4) AppleWebKit/605.1.15 Safari/17.4",
    "Mozilla/5.0 (X11; Linux x86_64; rv:125.0) Gecko/20100101 Firefox/125.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148",
]
BOT_AGENTS = ["python-requests/2.31.0", "okhttp/4.12.0", "Go-http-client/1.1"]
OTHER_COUNTRIES = ["IN", "GB", "DE", "SG", "LK", "AU", "CA"]


def _rand_public_ip(rng):
    return (f"{rng.choice([24, 37, 62, 78, 82, 95, 112, 124, 175, 203])}."
            f"{rng.randint(0, 255)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}")


def account_profile(n):
    """Same account number always gets the same usual IPs and home country."""
    rng = random.Random(n)
    ips = [_rand_public_ip(rng) for _ in range(rng.choice([1, 2]))]
    country = "US" if rng.random() > 0.05 else rng.choice(OTHER_COUNTRIES)
    return ips, country


class NormalUser(HttpUser):
    weight = 9
    wait_time = between(8, 40)          # human pace

    def on_start(self):
        self.user_num = (next(_counter) - 1) % N_ACCOUNTS + 1
        self.email = f"user{self.user_num}@example.com"
        self.ips, self.country = account_profile(self.user_num)
        self.ua = random.choice(BROWSERS)
        self._new_session()

    def _new_session(self):
        """Start a new visit: pick an IP, a session id, and log in."""
        if random.random() < NOVEL_IP_PROB:
            ip = _rand_public_ip(random)
        else:
            ip = random.choice(self.ips)
        self.session_id = f"sess_normal_{self.user_num}_{random.randint(100000, 999999)}"
        self.left_in_session = random.randint(4, 15)
        self.headers = {"X-Session-Id": self.session_id, "X-Country-Code": self.country,
                        "X-Forwarded-For": ip, "User-Agent": self.ua}
        self.token = None
        r = self.client.post("/auth/login", json={
            "email": self.email, "password": "correcthorsebatterystaple"}, headers=self.headers)
        if r.status_code == 200:
            self.token = r.json().get("token")

    def _tick(self):
        self.left_in_session -= 1
        if self.left_in_session <= 0:
            self._new_session()

    def auth_headers(self):
        h = dict(self.headers)
        if self.token:
            h["Authorization"] = f"Bearer {self.token}"
        return h

    @task(5)
    def browse_products(self):
        self.client.get("/products", headers=self.headers)
        self._tick()

    @task(3)
    def check_me(self):
        self.client.get("/auth/me", headers=self.auth_headers())
        self._tick()

    @task(1)
    def health_check(self):
        self.client.get("/health", headers=self.headers)
        self._tick()


class GoodBot(HttpUser):
    """A legitimate integration (price feed, uptime monitor): script UA,
    steady but not extreme pace, one stable IP, short polling sessions."""
    weight = 1
    wait_time = between(2, 10)

    def on_start(self):
        rng = random.Random(next(_bot_counter) + 10_000)
        self.ip = _rand_public_ip(rng)
        self.ua = rng.choice(BOT_AGENTS)
        self._new_session()

    def _new_session(self):
        self.session_id = f"sess_goodbot_{random.randint(100000, 999999)}"
        self.left_in_session = random.randint(10, 40)
        self.headers = {"X-Session-Id": self.session_id, "X-Country-Code": "US",
                        "X-Forwarded-For": self.ip, "User-Agent": self.ua}

    @task(4)
    def poll_products(self):
        self.client.get("/products", headers=self.headers)
        self.left_in_session -= 1
        if self.left_in_session <= 0:
            self._new_session()

    @task(1)
    def poll_health(self):
        self.client.get("/health", headers=self.headers)
        self.left_in_session -= 1
        if self.left_in_session <= 0:
            self._new_session()
