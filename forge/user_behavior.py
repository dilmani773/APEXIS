"""
apexis.forge.user_behavior
~~~~~~~~~~~~~~~~~~~~~~~~~~
Generates realistic user behavioral profiles.
Each profile defines how a user type interacts with the API —
request rates, preferred endpoints, session patterns, error tolerance.
"""

import numpy as np
from dataclasses import dataclass, field
from typing import List, Tuple


@dataclass
class UserProfile:
    user_id: str
    user_type: str                    # normal | power | bot | admin | attacker
    country: str
    ip_pool: List[str]                # IPs this user tends to use
    avg_rpm: float                    # avg requests per minute during active session
    rpm_std: float                    # variation in request rate
    active_hours: Tuple[int, int]     # (start_hour, end_hour) in local time
    preferred_endpoints: List[str]    # weighted endpoint preference
    session_duration_min: float       # avg session length in minutes
    error_tolerance: float            # % of 4xx before they stop (0-1)
    uses_mobile: bool
    auth_method: str                  # bearer | api_key | basic | none


# ── Endpoint catalogue ────────────────────────────────────────────────────────

API_ENDPOINTS = [
    # Auth
    ("POST", "/auth/login",                  "auth",      1.0),
    ("POST", "/auth/logout",                 "auth",      0.4),
    ("POST", "/auth/refresh",                "auth",      0.8),
    ("POST", "/auth/register",               "auth",      0.2),
    ("GET",  "/auth/me",                     "auth",      0.9),

    # Users
    ("GET",  "/users",                       "users",     0.6),
    ("GET",  "/users/{id}",                  "users",     0.9),
    ("PUT",  "/users/{id}",                  "users",     0.3),
    ("DELETE","/users/{id}",                 "users",     0.05),

    # Products / Catalogue
    ("GET",  "/products",                    "catalogue", 1.0),
    ("GET",  "/products/{id}",               "catalogue", 0.8),
    ("GET",  "/products/search",             "catalogue", 0.7),
    ("POST", "/products",                    "catalogue", 0.1),
    ("PUT",  "/products/{id}",               "catalogue", 0.1),

    # Orders
    ("POST", "/orders",                      "orders",    0.5),
    ("GET",  "/orders",                      "orders",    0.6),
    ("GET",  "/orders/{id}",                 "orders",    0.5),
    ("PUT",  "/orders/{id}/cancel",          "orders",    0.1),

    # Payments
    ("POST", "/payments/initiate",           "payments",  0.4),
    ("GET",  "/payments/{id}/status",        "payments",  0.4),
    ("POST", "/payments/refund",             "payments",  0.05),

    # Analytics (internal / admin)
    ("GET",  "/analytics/summary",           "analytics", 0.2),
    ("GET",  "/analytics/users",             "analytics", 0.15),
    ("GET",  "/analytics/revenue",           "analytics", 0.15),

    # Admin
    ("GET",  "/admin/users",                 "admin",     0.05),
    ("POST", "/admin/users/ban",             "admin",     0.02),
    ("GET",  "/admin/logs",                  "admin",     0.03),
    ("PUT",  "/admin/config",                "admin",     0.02),

    # Misc / Health
    ("GET",  "/health",                      "infra",     0.3),
    ("GET",  "/v1/status",                   "infra",     0.2),
    ("GET",  "/metrics",                     "infra",     0.1),

    # Sensitive / juicy targets for attackers
    ("GET",  "/users/export",                "sensitive", 0.05),
    ("GET",  "/payments/all",                "sensitive", 0.04),
    ("POST", "/auth/reset-password",         "sensitive", 0.15),
    ("GET",  "/admin/tokens",                "sensitive", 0.02),
]


# ── Response code distributions per user type ─────────────────────────────────

STATUS_DISTRIBUTIONS = {
    "normal": {
        200: 0.72, 201: 0.08, 204: 0.04,
        400: 0.06, 401: 0.03, 403: 0.02,
        404: 0.03, 429: 0.01, 500: 0.01,
    },
    "power": {
        200: 0.75, 201: 0.10, 204: 0.05,
        400: 0.04, 401: 0.02, 403: 0.01,
        404: 0.02, 429: 0.005, 500: 0.005,
    },
    "admin": {
        200: 0.80, 201: 0.08, 204: 0.05,
        400: 0.03, 401: 0.01, 403: 0.005,
        404: 0.01, 429: 0.005, 500: 0.01,
    },
    "bot": {
        200: 0.55, 201: 0.02, 204: 0.01,
        400: 0.10, 401: 0.08, 403: 0.05,
        404: 0.12, 429: 0.05, 500: 0.02,
    },
    "attacker": {
        200: 0.15, 201: 0.01, 204: 0.01,
        400: 0.20, 401: 0.30, 403: 0.18,
        404: 0.10, 429: 0.04, 500: 0.01,
    },
}


# ── Latency profiles (ms) per status code ─────────────────────────────────────

def sample_latency(status_code: int, rng: np.random.Generator) -> int:
    """Return a realistic latency in ms given the HTTP status code."""
    if status_code == 200:
        return max(10, int(rng.lognormal(mean=4.8, sigma=0.6)))   # ~120ms median
    elif status_code == 201:
        return max(20, int(rng.lognormal(mean=5.2, sigma=0.5)))   # ~180ms median
    elif status_code in (400, 401, 403):
        return max(5,  int(rng.lognormal(mean=3.5, sigma=0.4)))   # ~33ms — fast fail
    elif status_code == 404:
        return max(5,  int(rng.lognormal(mean=3.2, sigma=0.3)))
    elif status_code == 429:
        return max(2,  int(rng.lognormal(mean=2.8, sigma=0.3)))   # rate limit is instant
    elif status_code == 500:
        return max(50, int(rng.lognormal(mean=6.0, sigma=0.8)))   # server errors are slow
    else:
        return max(10, int(rng.lognormal(mean=4.5, sigma=0.5)))


def sample_payload_size(method: str, status_code: int, rng: np.random.Generator) -> int:
    """Return a realistic response payload size in bytes."""
    if method == "GET" and status_code == 200:
        return max(50, int(rng.lognormal(mean=7.0, sigma=1.2)))   # ~1.1KB median
    elif method == "POST" and status_code == 201:
        return max(20, int(rng.lognormal(mean=5.5, sigma=0.6)))
    elif status_code in (400, 401, 403, 404):
        return int(rng.uniform(80, 300))                           # small error body
    elif status_code == 429:
        return int(rng.uniform(50, 150))
    else:
        return max(10, int(rng.lognormal(mean=5.0, sigma=0.8)))


def sample_status(user_type: str, rng: np.random.Generator) -> int:
    dist = STATUS_DISTRIBUTIONS.get(user_type, STATUS_DISTRIBUTIONS["normal"])
    codes = list(dist.keys())
    probs = list(dist.values())
    return int(rng.choice(codes, p=probs))