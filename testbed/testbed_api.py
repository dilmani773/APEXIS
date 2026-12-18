"""
APEXIS Real-Traffic Testbed
~~~~~~~~~~~~~~~~~~~~~~~~~~~~
A small FastAPI app with realistic endpoints, logging every request in the
SAME schema as data/raw/apexis_logs.csv, so real traffic plugs directly into
your existing extractor.py and trained models with zero changes.

Run:
    pip install fastapi uvicorn --break-system-packages
    uvicorn testbed_api:app --host 0.0.0.0 --port 9000

Logs are written to testbed_logs.csv as requests come in.
"""

import csv
import time
import uuid
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import JSONResponse

app = FastAPI(title="APEXIS Testbed API")

LOG_PATH = Path("testbed_logs.csv")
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
    if not LOG_PATH.exists():
        with open(LOG_PATH, "w", newline="") as f:
            csv.writer(f).writerow(COLUMNS)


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
        datetime.now(timezone.utc).isoformat(),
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
        _log_request(request, "/auth/login", 200, t0, len(str(resp)), email, "password", sid)
        return resp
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
        _log_request(request, "/auth/me", 200, t0, len(str(resp)), user, "token", sid)
        return resp
    _log_request(request, "/auth/me", 401, t0, 20, "unknown", "token", sid)
    raise HTTPException(status_code=401, detail="invalid token")


@app.get("/products")
async def products(request: Request):
    t0 = time.time()
    sid = _session_id(request)
    resp = {"products": FAKE_PRODUCTS}
    _log_request(request, "/products", 200, t0, len(str(resp)), ("anon_" + sid), "none", sid)
    return resp


@app.get("/users/export")
async def export_users(request: Request):
    t0 = time.time()
    token = request.headers.get("authorization", "").replace("Bearer ", "")
    sid = _session_id(request)
    user = VALID_TOKENS.get(token)
    if not user:
        _log_request(request, "/users/export", 401, t0, 20, "unknown", "token", sid)
        raise HTTPException(status_code=401, detail="invalid token")
    # Large payload on purpose -- this endpoint is meant to look sensitive
    resp = {"users": [{"id": i, "email": f"user{i}@example.com"} for i in range(1, 500)]}
    _log_request(request, "/users/export", 200, t0, len(str(resp)), user, "token", sid)
    return resp


@app.get("/admin/users")
async def admin_users(request: Request):
    t0 = time.time()
    token = request.headers.get("authorization", "").replace("Bearer ", "")
    sid = _session_id(request)
    user = VALID_TOKENS.get(token)
    if not user or "1" not in user:  # pretend only user1 is admin
        _log_request(request, "/admin/users", 403, t0, 20, user or "unknown", "token", sid)
        raise HTTPException(status_code=403, detail="forbidden")
    resp = {"admin": True, "users": 500}
    _log_request(request, "/admin/users", 200, t0, len(str(resp)), user, "token", sid)
    return resp


@app.get("/health")
async def health(request: Request):
    t0 = time.time()
    sid = _session_id(request)
    _log_request(request, "/health", 200, t0, 15, ("anon_" + sid), "none", sid)
    return {"status": "ok"}


@app.get("/{full_path:path}")
async def catch_all(full_path: str, request: Request):
    # Anything not matched above -- useful for endpoint-scanning attacks
    t0 = time.time()
    sid = _session_id(request)
    _log_request(request, f"/{full_path}", 404, t0, 9, ("anon_" + sid), "none", sid)
    return JSONResponse(status_code=404, content={"detail": "not found"})
