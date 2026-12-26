"""
APEXIS Real-Traffic Testbed
~~~~~~~~~~~~~~~~~~~~~~~~~~~~
A small FastAPI app with realistic endpoints, logging every request in the
SAME schema as data/raw/apexis_logs.csv, so real traffic plugs directly into
your existing extractor.py and trained models with zero changes.

Run:
    pip install fastapi uvicorn --break-system-packages
    uvicorn testbed_api:app --host 0.0.0.0 --port 9000

Logs are written to testbed_logs.csv as requests come in. Set the
APEXIS_LOG environment variable to write a different file per run, e.g.
(PowerShell):  $env:APEXIS_LOG="testbed_logs_run1.csv"

Simulated backend latency (Round 4): this app has no database, so on its
own it answers in a few milliseconds, which no real API does. Each
response is delayed by a lognormal "backend" time that depends ONLY on
the endpoint and status code, never on who is calling or whether the
request is an attack. Turn it off with APEXIS_SIM_LATENCY=0.
"""

import asyncio
import collections
import csv
import os
import random
import time
import uuid
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import JSONResponse

app = FastAPI(title="APEXIS Testbed API")

LOG_PATH = Path(os.environ.get("APEXIS_LOG", "testbed_logs.csv"))
SIM_LATENCY = os.environ.get("APEXIS_SIM_LATENCY", "1") != "0"
_lat_rng = random.Random()


async def _backend_delay(endpoint: str, status_code: int):
    """Lognormal backend time. Depends only on endpoint and status code."""
    if not SIM_LATENCY:
        return
    if status_code == 404:
        mu, sigma = 3.0, 0.3            # ~20 ms: router miss, no backend work
    elif 400 <= status_code < 500:
        mu, sigma = 3.4, 0.4            # ~30 ms: fast auth/permission fail
    elif endpoint == "/users/export":
        mu, sigma = 5.5, 0.5            # ~245 ms: big query
    elif endpoint == "/health":
        mu, sigma = 2.3, 0.3            # ~10 ms
    else:
        mu, sigma = 4.6, 0.5            # ~100 ms: normal DB-backed read
    await asyncio.sleep(_lat_rng.lognormvariate(mu, sigma) / 1000.0)
COLUMNS = [
    "request_id", "timestamp", "user_id", "ip_address", "method", "endpoint",
    "status_code", "latency_ms", "payload_size_b", "user_agent", "auth_method",
    "country_code", "session_id", "requests_in_session",
]

# In-memory session request counters (per session_id)
_session_counts = defaultdict(int)

# A small pool of "valid" users/tokens, for realistic auth behavior
VALID_TOKENS = {f"tok_user{i}": f"user{i}" for i in range(1, 201)}
VALID_LOGINS = {f"user{i}@example.com": "correcthorsebatterystaple" for i in range(1, 201)}

# Some fake product/data payloads so responses have realistic size
FAKE_PRODUCTS = [{"id": i, "name": f"Product {i}", "price": 9.99 + i} for i in range(1, 51)]


def _init_log():
    # Refuse to add a new run to a file that already holds traffic: mixing
    # runs silently ruins the evaluation (this happened once in Round 4).
    # Set APEXIS_APPEND=1 only if you really mean to continue a stopped run.
    if LOG_PATH.exists() and LOG_PATH.stat().st_size > 200 and os.environ.get("APEXIS_APPEND") != "1":
        raise SystemExit(
            f"\n[testbed_api] {LOG_PATH} already contains traffic. Use a new file name, e.g.\n"
            f'    $env:APEXIS_LOG="testbed_logs_run2.csv"\n'
            f"or delete/rename the old file first. (Set APEXIS_APPEND=1 to append on purpose.)\n")
    if not LOG_PATH.exists():
        with open(LOG_PATH, "w", newline="") as f:
            csv.writer(f).writerow(COLUMNS)
    print(f"[testbed_api] logging to {LOG_PATH.resolve()}  (simulated latency: {SIM_LATENCY}, "
          f"rate limit: {os.environ.get('APEXIS_RATE_LIMIT', '60')} req / "
          f"{os.environ.get('APEXIS_RATE_WINDOW', '10')} s per IP)")


_init_log()


def _client_ip(request: Request) -> str:
    # Honor X-Forwarded-For so attack tools / scripts can simulate different
    # source IPs against a single local server (standard practice for testbeds).
    fwd = request.headers.get("x-forwarded-for")
    return fwd.split(",")[0].strip() if fwd else (request.client.host if request.client else "0.0.0.0")


def _log_request(request: Request, endpoint: str, status_code: int, start_time: float,
                  payload_size: int, user_id: str, auth_method: str, session_id: str):
    latency_ms = round((time.time() - start_time) * 1000, 2)
    _session_counts[session_id] += 1
    row = [
        str(uuid.uuid4()),
        datetime.now(timezone.utc).isoformat(timespec="microseconds"),
        user_id or "anonymous",
        _client_ip(request),
        request.method,
        endpoint,
        status_code,
        latency_ms,
        payload_size,
        request.headers.get("user-agent", "unknown"),
        auth_method,
        request.headers.get("x-country-code", "US"),  # scripts can spoof this header to simulate geo
        session_id,
        _session_counts[session_id],
    ]
    with open(LOG_PATH, "a", newline="") as f:
        csv.writer(f).writerow(row)


def _session_id(request: Request) -> str:
    return request.headers.get("x-session-id", "sess_" + _client_ip(request))


# ── Per-IP rate limiter (Round 4) ────────────────────────────────────────────
# Real APIs answer floods with 429 Too Many Requests; v2 of this testbed had
# no limiter, so "rate-limit abuse" only ever got 200s. Sliding window per
# source IP: more than RATE_LIMIT requests in RATE_WINDOW_S seconds -> 429.
# 60 per 10 s (6 req/s) is far above any normal client here (humans: one
# request per 8-40 s; good bots: one per 2-10 s) and above a pace-limited
# scraper (~4-5 req/s), so only true floods hit it. Same rule for everyone.
RATE_LIMIT = int(os.environ.get("APEXIS_RATE_LIMIT", "60"))
RATE_WINDOW_S = float(os.environ.get("APEXIS_RATE_WINDOW", "10"))
_hits: dict = collections.defaultdict(collections.deque)


@app.middleware("http")
async def rate_limiter(request: Request, call_next):
    if RATE_LIMIT <= 0:
        return await call_next(request)
    t0 = time.time()
    ip = _client_ip(request)
    q = _hits[ip]
    while q and t0 - q[0] > RATE_WINDOW_S:
        q.popleft()
    q.append(t0)
    if len(q) > RATE_LIMIT:
        sid = _session_id(request)
        auth = "token" if request.headers.get("authorization") else "none"
        await _backend_delay(request.url.path, 429)
        _log_request(request, request.url.path, 429, t0, 20, "anon_" + sid, auth, sid)
        return JSONResponse(status_code=429, content={"detail": "rate limit exceeded"})
    return await call_next(request)


@app.post("/auth/login")
async def login(request: Request):
    t0 = time.time()
    content_type = request.headers.get("content-type", "")
    try:
        if "application/json" in content_type:
            body = await request.json()
        else:
            form = await request.form()
            body = dict(form)
    except Exception:
        body = {}
    email = body.get("email", "")
    password = body.get("password", "")
    sid = _session_id(request)

    if VALID_LOGINS.get(email) == password:
        resp = {"token": f"tok_{email.split('@')[0]}", "status": "ok"}
        await _backend_delay("/auth/login", 200)
        _log_request(request, "/auth/login", 200, t0, len(str(resp)), email, "password", sid)
        return resp
    await _backend_delay("/auth/login", 401)
    _log_request(request, "/auth/login", 401, t0, 20, email or "unknown", "password", sid)
    raise HTTPException(status_code=401, detail="invalid credentials")


@app.get("/auth/me")
async def me(request: Request):
    t0 = time.time()
    token = request.headers.get("authorization", "").replace("Bearer ", "")
    sid = _session_id(request)
    user = VALID_TOKENS.get(token)
    if user:
        resp = {"user": user}
        await _backend_delay("/auth/me", 200)
        _log_request(request, "/auth/me", 200, t0, len(str(resp)), user, "token", sid)
        return resp
    await _backend_delay("/auth/me", 401)
    _log_request(request, "/auth/me", 401, t0, 20, "unknown", "token", sid)
    raise HTTPException(status_code=401, detail="invalid token")


@app.get("/products")
async def products(request: Request):
    t0 = time.time()
    sid = _session_id(request)
    resp = {"products": FAKE_PRODUCTS}
    await _backend_delay("/products", 200)
    _log_request(request, "/products", 200, t0, len(str(resp)), ("anon_" + sid), "none", sid)
    return resp


@app.get("/users/export")
async def export_users(request: Request):
    t0 = time.time()
    token = request.headers.get("authorization", "").replace("Bearer ", "")
    sid = _session_id(request)
    user = VALID_TOKENS.get(token)
    if not user:
        await _backend_delay("/users/export", 401)
        _log_request(request, "/users/export", 401, t0, 20, "unknown", "token", sid)
        raise HTTPException(status_code=401, detail="invalid token")
    # Large payload on purpose -- this endpoint is meant to look sensitive
    resp = {"users": [{"id": i, "email": f"user{i}@example.com"} for i in range(1, 500)]}
    await _backend_delay("/users/export", 200)
    _log_request(request, "/users/export", 200, t0, len(str(resp)), user, "token", sid)
    return resp


@app.get("/admin/users")
async def admin_users(request: Request):
    t0 = time.time()
    token = request.headers.get("authorization", "").replace("Bearer ", "")
    sid = _session_id(request)
    user = VALID_TOKENS.get(token)
    if not user or "1" not in user:  # pretend only user1 is admin
        await _backend_delay("/admin/users", 403)
        _log_request(request, "/admin/users", 403, t0, 20, user or "unknown", "token", sid)
        raise HTTPException(status_code=403, detail="forbidden")
    resp = {"admin": True, "users": 500}
    await _backend_delay("/admin/users", 200)
    _log_request(request, "/admin/users", 200, t0, len(str(resp)), user, "token", sid)
    return resp


@app.get("/health")
async def health(request: Request):
    t0 = time.time()
    sid = _session_id(request)
    await _backend_delay("/health", 200)
    _log_request(request, "/health", 200, t0, 15, ("anon_" + sid), "none", sid)
    return {"status": "ok"}


@app.get("/{full_path:path}")
async def catch_all(full_path: str, request: Request):
    # Anything not matched above -- useful for endpoint-scanning attacks
    t0 = time.time()
    sid = _session_id(request)
    await _backend_delay(f"/{full_path}", 404)
    _log_request(request, f"/{full_path}", 404, t0, 9, ("anon_" + sid), "none", sid)
    return JSONResponse(status_code=404, content={"detail": "not found"})
