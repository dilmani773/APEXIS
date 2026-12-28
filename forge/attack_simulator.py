"""
apexis.forge.attack_simulator
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
Injects realistic attack pattern records into the log stream.

Each attack type has a distinct behavioral signature that the ML
models in /brain will later learn to detect:

  credential_stuffing  → burst of POST /auth/login from rotating IPs,
                         high 401 rate, short inter-request delay
  bot_scraping         → sequential GET /products, low latency variance,
                         no session depth, inhuman consistency
  rate_limit_abuse     → sustained high-RPM from single IP, 429 cascade
  token_abuse          → valid bearer token used from unusual IP/geo,
                         accessing sensitive endpoints
  endpoint_scanning    → systematic 404 bursts across many paths,
                         probing for undocumented routes
  data_exfiltration    → large payload GETs to /export /all endpoints,
                         often after a period of normal-looking activity
"""

import uuid
import random
import numpy as np
from datetime import datetime, timedelta
from typing import List, Dict, Any

from forge.user_behavior import API_ENDPOINTS, sample_latency, sample_payload_size


# ── Attack type registry ──────────────────────────────────────────────────────

ATTACK_TYPES = [
    "credential_stuffing",
    "bot_scraping",
    "rate_limit_abuse",
    "token_abuse",
    "endpoint_scanning",
    "data_exfiltration",
]

# Sensitive endpoints bots / attackers specifically target
SENSITIVE_PATHS = [
    ("GET",  "/users/export"),
    ("GET",  "/payments/all"),
    ("POST", "/auth/reset-password"),
    ("GET",  "/admin/tokens"),
    ("GET",  "/admin/users"),
    ("GET",  "/analytics/revenue"),
]

AUTH_ENDPOINT   = ("POST", "/auth/login")
PRODUCT_PATHS   = [ep for ep in API_ENDPOINTS if ep[3] == "catalogue" or "products" in ep[1]]
ALL_PATHS       = [(ep[0], ep[1]) for ep in API_ENDPOINTS]


def _rand_ip(rng: np.random.Generator, subnet: str = None) -> str:
    """Generate a random IPv4. If subnet given, stay within it."""
    if subnet:
        parts = subnet.split(".")
        return f"{parts[0]}.{parts[1]}.{rng.integers(0,255)}.{rng.integers(1,254)}"
    return f"{rng.integers(1,223)}.{rng.integers(0,255)}.{rng.integers(0,255)}.{rng.integers(1,254)}"


def _fake_ua(rng: np.random.Generator, bot: bool = False) -> str:
    bots = [
        "python-requests/2.31.0",
        "Go-http-client/1.1",
        "curl/7.88.1",
        "Scrapy/2.11.0 (+https://scrapy.org)",
        "Mozilla/5.0 (compatible; BotX/1.0)",
        "axios/1.4.0",
        "Java/17.0.6",
    ]
    browsers = [
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Safari/605.1.15",
        "Mozilla/5.0 (X11; Linux x86_64; rv:109.0) Gecko/20100101 Firefox/121.0",
        "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148",
    ]
    pool = bots if bot else browsers
    return str(rng.choice(pool))


def _base_record(
    timestamp: datetime,
    method: str,
    path: str,
    status: int,
    user_id: str,
    ip: str,
    ua: str,
    rng: np.random.Generator,
    attack_type: str,
    latency_override: int = None,
    payload_override: int = None,
) -> Dict[str, Any]:
    latency = latency_override if latency_override else sample_latency(status, rng)
    payload = payload_override if payload_override else sample_payload_size(method, status, rng)

    return {
        "request_id":      str(uuid.uuid4()),
        "timestamp":       timestamp.isoformat(),
        "user_id":         user_id,
        "ip_address":      ip,
        "method":          method,
        "endpoint":        path,
        "status_code":     status,
        "latency_ms":      latency,
        "payload_size_b":  payload,
        "user_agent":      ua,
        "auth_method":     "bearer",
        "country_code":    "XX",          # placeholder: replaced per campaign in
                                          # log_generator.generate_dataset()
        "is_attack":       1,
        "attack_type":     attack_type,
    }


# ── Individual attack generators ──────────────────────────────────────────────

def generate_credential_stuffing(
    start_time: datetime,
    rng: np.random.Generator,
    target_users: List[str] = None,
    n_requests: int = None,
) -> List[Dict[str, Any]]:
    """
    Credential stuffing: many IPs, same endpoint, high 401 rate.
    Distinct pattern: inter-request gap of 0.1–2s, rotating IPs per attempt.

    Accounts: a leaked list of usernames, tried again and again. Most are
    real accounts (target_users, passed in by the generator); the rest do
    not exist. Earlier version: every request used a brand-new fake user,
    so the per-user window count was 1 for 100% of credential-stuffing rows
    (3.7% of normal rows): a hidden label. Non-existent names use the same
    "u_" + 10 hex format as real users, so the format gives nothing away.
    """
    n = n_requests or int(rng.integers(200, 800))
    records = []
    t = start_time
    attacker_pool = [_rand_ip(rng) for _ in range(int(rng.integers(20, 80)))]
    n_targets = int(rng.integers(30, 101))
    n_real = int(round(n_targets * 0.7)) if target_users else 0
    targets = [str(u) for u in rng.choice(target_users, size=min(n_real, len(target_users)),
                                           replace=False)] if n_real else []
    targets += [f"u_{int(rng.integers(0, 16 ** 10)):010x}" for _ in range(n_targets - len(targets))]

    for i in range(n):
        ip  = str(rng.choice(attacker_pool))
        uid = str(rng.choice(targets))
        ua  = _fake_ua(rng, bot=True)

        # ~75% of attempts fail (401), ~5% succeed (200), rest are 403/429
        status = int(rng.choice(
            [401, 401, 401, 200, 403, 429],
            p=[0.60, 0.10, 0.10, 0.05, 0.10, 0.05]
        ))

        records.append(_base_record(
            timestamp=t,
            method=AUTH_ENDPOINT[0],
            path=AUTH_ENDPOINT[1],
            status=status,
            user_id=uid,
            ip=ip,
            ua=ua,
            rng=rng,
            attack_type="credential_stuffing",
            latency_override=int(rng.integers(80, 250)),
        ))
        # Very tight inter-request timing — bot-like
        t += timedelta(seconds=float(rng.uniform(0.05, 1.8)))

    return records


def generate_bot_scraping(
    start_time: datetime,
    rng: np.random.Generator,
    n_requests: int = None,
) -> List[Dict[str, Any]]:
    """
    Bot scraping: sequential product/catalogue hits, inhuman consistency,
    one or few IPs, no variation in latency pattern from client side.
    """
    n = n_requests or int(rng.integers(300, 1200))
    records = []
    t = start_time
    ip  = _rand_ip(rng)
    uid = f"bot_{uuid.uuid4().hex[:8]}"
    ua  = _fake_ua(rng, bot=True)

    product_paths = [
        ("GET", "/products"),
        ("GET", "/products/{id}"),
        ("GET", "/products/search"),
    ]

    for _ in range(n):
        method, path = product_paths[_ % len(product_paths)]
        # Inject a product ID if needed
        if "{id}" in path:
            path = path.replace("{id}", str(rng.integers(1, 50000)))

        records.append(_base_record(
            timestamp=t,
            method=method,
            path=path,
            status=200,
            user_id=uid,
            ip=ip,
            ua=ua,
            rng=rng,
            attack_type="bot_scraping",
            latency_override=int(rng.integers(18, 35)),   # suspiciously fast & consistent
        ))
        # Almost perfectly regular cadence — not human
        t += timedelta(seconds=float(rng.uniform(0.08, 0.15)))

    return records


def generate_rate_limit_abuse(
    start_time: datetime,
    rng: np.random.Generator,
    n_requests: int = None,
) -> List[Dict[str, Any]]:
    """
    Rate limit abuse: single IP hammering any endpoint at very high RPM.
    Triggers 429s, then may rotate IP and resume.
    """
    n = n_requests or int(rng.integers(150, 500))
    records = []
    t = start_time
    ips = [_rand_ip(rng) for _ in range(3)]   # small IP pool
    uid = f"rla_{uuid.uuid4().hex[:8]}"
    ua  = _fake_ua(rng, bot=True)

    target_method, target_path, _, _ = random.choice(API_ENDPOINTS)
    ip_idx = 0

    for i in range(n):
        # After N hits, rotate IP (simulates evading per-IP limit)
        if i > 0 and i % int(rng.integers(40, 80)) == 0:
            ip_idx = (ip_idx + 1) % len(ips)

        # Lots of 429s
        status = int(rng.choice([200, 429, 429, 429, 400], p=[0.25, 0.45, 0.15, 0.10, 0.05]))

        records.append(_base_record(
            timestamp=t,
            method=target_method,
            path=target_path,
            status=status,
            user_id=uid,
            ip=ips[ip_idx],
            ua=ua,
            rng=rng,
            attack_type="rate_limit_abuse",
            latency_override=int(rng.integers(5, 40)),
        ))
        t += timedelta(seconds=float(rng.uniform(0.02, 0.3)))

    return records


def generate_token_abuse(
    start_time: datetime,
    rng: np.random.Generator,
    legitimate_user_id: str,
    n_requests: int = None,
) -> List[Dict[str, Any]]:
    """
    Token abuse: stolen/leaked token used from foreign IP to hit sensitive endpoints.
    The user_id looks legitimate but geo & IP are anomalous.
    """
    n = n_requests or int(rng.integers(30, 120))
    records = []
    t = start_time
    ip  = _rand_ip(rng)   # entirely different subnet from user's real IP
    ua  = _fake_ua(rng, bot=False)   # often uses real browser UA to blend in

    # Targets sensitive endpoints
    targets = SENSITIVE_PATHS + [
        ("GET", "/users/export"),
        ("GET", "/analytics/revenue"),
        ("GET", "/admin/tokens"),
    ]

    for _ in range(n):
        method, path = targets[_ % len(targets)]
        status = int(rng.choice([200, 200, 403, 401], p=[0.55, 0.20, 0.15, 0.10]))

        records.append(_base_record(
            timestamp=t,
            method=method,
            path=path,
            status=status,
            user_id=legitimate_user_id,   # looks like a real user
            ip=ip,
            ua=ua,
            rng=rng,
            attack_type="token_abuse",
        ))
        t += timedelta(seconds=float(rng.uniform(1.0, 8.0)))   # more deliberate pacing

    return records


def generate_endpoint_scanning(
    start_time: datetime,
    rng: np.random.Generator,
    n_requests: int = None,
) -> List[Dict[str, Any]]:
    """
    Endpoint scanning: systematic probing of paths, high 404 rate,
    trying to discover undocumented or admin routes.
    """
    n = n_requests or int(rng.integers(100, 400))
    records = []
    t = start_time
    ip  = _rand_ip(rng)
    uid = f"scan_{uuid.uuid4().hex[:8]}"
    ua  = _fake_ua(rng, bot=True)

    # Probed paths — mix of real and invented
    probe_paths = (
        [ep[1] for ep in API_ENDPOINTS] +
        ["/api/v1/admin", "/api/v2/users", "/.env", "/config",
         "/backup", "/api/swagger", "/graphql", "/v2/payments",
         "/internal/metrics", "/debug", "/api/keys", "/secret",
         "/admin/export", "/api/v3/tokens", "/creds"]
    )

    for i in range(n):
        path   = probe_paths[i % len(probe_paths)]
        status = int(rng.choice([404, 403, 200, 400], p=[0.60, 0.20, 0.12, 0.08]))

        records.append(_base_record(
            timestamp=t,
            method="GET",
            path=path,
            status=status,
            user_id=uid,
            ip=ip,
            ua=ua,
            rng=rng,
            attack_type="endpoint_scanning",
            latency_override=int(rng.integers(10, 60)),
        ))
        t += timedelta(seconds=float(rng.uniform(0.1, 0.8)))

    return records


def generate_data_exfiltration(
    start_time: datetime,
    rng: np.random.Generator,
    legitimate_user_id: str,
    n_requests: int = None,
) -> List[Dict[str, Any]]:
    """
    Data exfiltration: large bulk exports, often preceded by normal activity.
    Abnormally large response payloads, hits /export /all endpoints.
    """
    n = n_requests or int(rng.integers(20, 80))
    records = []
    t = start_time
    ip  = _rand_ip(rng)
    ua  = _fake_ua(rng, bot=False)

    exfil_targets = [
        ("GET", "/users/export"),
        ("GET", "/payments/all"),
        ("GET", "/analytics/users"),
        ("GET", "/analytics/revenue"),
        ("GET", "/orders"),
    ]

    for i in range(n):
        method, path = exfil_targets[i % len(exfil_targets)]
        status = int(rng.choice([200, 200, 200, 403], p=[0.60, 0.20, 0.05, 0.15]))

        # Key signal: abnormally large payloads
        payload = int(rng.lognormal(mean=13.0, sigma=1.0))   # ~440KB median

        records.append(_base_record(
            timestamp=t,
            method=method,
            path=path,
            status=status,
            user_id=legitimate_user_id,
            ip=ip,
            ua=ua,
            rng=rng,
            attack_type="data_exfiltration",
            latency_override=int(rng.integers(800, 4000)),   # slow — large response
            payload_override=payload,
        ))
        t += timedelta(seconds=float(rng.uniform(2.0, 15.0)))

    return records


# ── Dispatcher ────────────────────────────────────────────────────────────────

ATTACK_GENERATORS = {
    "credential_stuffing": generate_credential_stuffing,
    "bot_scraping":        generate_bot_scraping,
    "rate_limit_abuse":    generate_rate_limit_abuse,
    "token_abuse":         generate_token_abuse,
    "endpoint_scanning":   generate_endpoint_scanning,
    "data_exfiltration":   generate_data_exfiltration,
}