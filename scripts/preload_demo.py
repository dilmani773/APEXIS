"""
scripts/preload_demo.py
~~~~~~~~~~~~~~~~~~~~~~~~
Pre-loads demo attack records into SQLite at Docker build time.
This ensures the HF Spaces demo has data visible immediately —
no need to click "RUN FULL DEMO" first.

Run automatically during Docker build (see Dockerfile).
Can also be run manually: python scripts/preload_demo.py
"""

import asyncio
import sys
import os
import uuid
from datetime import datetime, timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


async def main():
    from backend.core.database import init_db, AsyncSessionLocal, AlertModel
    from backend.core.model_loader import load_models, score_records

    print("[preload] Initialising database...")
    await init_db()

    print("[preload] Loading models...")
    load_models()

    base_time = datetime.utcnow()
    def ts(offset_sec=0):
        return (base_time - timedelta(seconds=offset_sec)).isoformat()

    def rid(tag):
        return f"demo-{tag}-{uuid.uuid4().hex[:8]}"

    # ── 35 demo records — all 6 attack types + normal ─────────────────────────
    records = [

        # Credential Stuffing (6)
        {"request_id": rid("cs"), "timestamp": ts(310), "user_id": "anon_f3a2b1c0", "ip_address": "45.33.32.156", "method": "POST", "endpoint": "/auth/login",    "status_code": 401, "latency_ms": 112,  "payload_size_b": 178,    "user_agent": "python-requests/2.31.0",                                                                     "auth_method": "none",   "country_code": "XX", "session_id": "sess-cs1", "requests_in_session": 1},
        {"request_id": rid("cs"), "timestamp": ts(309), "user_id": "anon_c1d2e3f4", "ip_address": "45.33.32.157", "method": "POST", "endpoint": "/auth/login",    "status_code": 401, "latency_ms": 108,  "payload_size_b": 182,    "user_agent": "python-requests/2.31.0",                                                                     "auth_method": "none",   "country_code": "XX", "session_id": "sess-cs1", "requests_in_session": 2},
        {"request_id": rid("cs"), "timestamp": ts(308), "user_id": "anon_a5b6c7d8", "ip_address": "45.33.32.158", "method": "POST", "endpoint": "/auth/login",    "status_code": 401, "latency_ms": 119,  "payload_size_b": 175,    "user_agent": "python-requests/2.31.0",                                                                     "auth_method": "none",   "country_code": "XX", "session_id": "sess-cs1", "requests_in_session": 3},
        {"request_id": rid("cs"), "timestamp": ts(307), "user_id": "anon_e9f0a1b2", "ip_address": "45.33.32.159", "method": "POST", "endpoint": "/auth/login",    "status_code": 401, "latency_ms": 115,  "payload_size_b": 180,    "user_agent": "python-requests/2.31.0",                                                                     "auth_method": "none",   "country_code": "XX", "session_id": "sess-cs1", "requests_in_session": 4},
        {"request_id": rid("cs"), "timestamp": ts(306), "user_id": "anon_c3d4e5f6", "ip_address": "45.33.32.160", "method": "POST", "endpoint": "/auth/login",    "status_code": 401, "latency_ms": 122,  "payload_size_b": 177,    "user_agent": "python-requests/2.31.0",                                                                     "auth_method": "none",   "country_code": "XX", "session_id": "sess-cs1", "requests_in_session": 5},
        {"request_id": rid("cs"), "timestamp": ts(305), "user_id": "anon_g7h8i9j0", "ip_address": "45.33.32.161", "method": "POST", "endpoint": "/auth/login",    "status_code": 200, "latency_ms": 145,  "payload_size_b": 420,    "user_agent": "python-requests/2.31.0",                                                                     "auth_method": "bearer", "country_code": "XX", "session_id": "sess-cs1", "requests_in_session": 6},

        # Data Exfiltration (4)
        {"request_id": rid("ex"), "timestamp": ts(280), "user_id": "u_legit01",    "ip_address": "54.204.34.10",  "method": "GET",  "endpoint": "/users/export",   "status_code": 200, "latency_ms": 3840, "payload_size_b": 487200,  "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0 Safari/537.36",                  "auth_method": "bearer", "country_code": "XX", "session_id": "sess-ex1", "requests_in_session": 1},
        {"request_id": rid("ex"), "timestamp": ts(265), "user_id": "u_legit01",    "ip_address": "54.204.34.10",  "method": "GET",  "endpoint": "/payments/all",   "status_code": 200, "latency_ms": 4120, "payload_size_b": 612800,  "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0 Safari/537.36",                  "auth_method": "bearer", "country_code": "XX", "session_id": "sess-ex1", "requests_in_session": 2},
        {"request_id": rid("ex"), "timestamp": ts(250), "user_id": "u_legit01",    "ip_address": "54.204.34.10",  "method": "GET",  "endpoint": "/analytics/revenue","status_code": 200,"latency_ms": 2980, "payload_size_b": 358400,  "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0 Safari/537.36",                  "auth_method": "bearer", "country_code": "XX", "session_id": "sess-ex1", "requests_in_session": 3},
        {"request_id": rid("ex"), "timestamp": ts(235), "user_id": "u_legit02",    "ip_address": "54.204.34.11",  "method": "GET",  "endpoint": "/users/export",   "status_code": 200, "latency_ms": 3650, "payload_size_b": 524800,  "user_agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Safari/605.1.15",                           "auth_method": "bearer", "country_code": "XX", "session_id": "sess-ex2", "requests_in_session": 1},

        # Bot Scraping (6)
        {"request_id": rid("bs"), "timestamp": ts(220), "user_id": "bot_sc1a2b3c", "ip_address": "103.21.44.55",  "method": "GET",  "endpoint": "/products",       "status_code": 200, "latency_ms": 21,   "payload_size_b": 1082,   "user_agent": "Scrapy/2.11.0 (+https://scrapy.org)",                                                        "auth_method": "none",   "country_code": "SG", "session_id": "sess-bs1", "requests_in_session": 1},
        {"request_id": rid("bs"), "timestamp": ts(219), "user_id": "bot_sc1a2b3c", "ip_address": "103.21.44.55",  "method": "GET",  "endpoint": "/products/14521", "status_code": 200, "latency_ms": 19,   "payload_size_b": 1055,   "user_agent": "Scrapy/2.11.0 (+https://scrapy.org)",                                                        "auth_method": "none",   "country_code": "SG", "session_id": "sess-bs1", "requests_in_session": 2},
        {"request_id": rid("bs"), "timestamp": ts(218), "user_id": "bot_sc1a2b3c", "ip_address": "103.21.44.55",  "method": "GET",  "endpoint": "/products/14522", "status_code": 200, "latency_ms": 22,   "payload_size_b": 1071,   "user_agent": "Scrapy/2.11.0 (+https://scrapy.org)",                                                        "auth_method": "none",   "country_code": "SG", "session_id": "sess-bs1", "requests_in_session": 3},
        {"request_id": rid("bs"), "timestamp": ts(217), "user_id": "bot_sc1a2b3c", "ip_address": "103.21.44.55",  "method": "GET",  "endpoint": "/products/search","status_code": 200, "latency_ms": 20,   "payload_size_b": 2340,   "user_agent": "Scrapy/2.11.0 (+https://scrapy.org)",                                                        "auth_method": "none",   "country_code": "SG", "session_id": "sess-bs1", "requests_in_session": 4},
        {"request_id": rid("bs"), "timestamp": ts(216), "user_id": "bot_sc1a2b3c", "ip_address": "103.21.44.55",  "method": "GET",  "endpoint": "/products/14523", "status_code": 200, "latency_ms": 18,   "payload_size_b": 1044,   "user_agent": "Scrapy/2.11.0 (+https://scrapy.org)",                                                        "auth_method": "none",   "country_code": "SG", "session_id": "sess-bs1", "requests_in_session": 5},
        {"request_id": rid("bs"), "timestamp": ts(215), "user_id": "bot_sc1a2b3c", "ip_address": "103.21.44.55",  "method": "GET",  "endpoint": "/products/14524", "status_code": 200, "latency_ms": 21,   "payload_size_b": 1067,   "user_agent": "Scrapy/2.11.0 (+https://scrapy.org)",                                                        "auth_method": "none",   "country_code": "SG", "session_id": "sess-bs1", "requests_in_session": 6},

        # Rate Limit Abuse (5)
        {"request_id": rid("rl"), "timestamp": ts(200), "user_id": "rla_x9y8z7w6", "ip_address": "185.220.101.5", "method": "POST", "endpoint": "/orders",         "status_code": 429, "latency_ms": 8,    "payload_size_b": 95,     "user_agent": "axios/1.4.0",                                                                                "auth_method": "bearer", "country_code": "DE", "session_id": "sess-rl1", "requests_in_session": 1},
        {"request_id": rid("rl"), "timestamp": ts(199), "user_id": "rla_x9y8z7w6", "ip_address": "185.220.101.5", "method": "POST", "endpoint": "/orders",         "status_code": 429, "latency_ms": 7,    "payload_size_b": 95,     "user_agent": "axios/1.4.0",                                                                                "auth_method": "bearer", "country_code": "DE", "session_id": "sess-rl1", "requests_in_session": 2},
        {"request_id": rid("rl"), "timestamp": ts(198), "user_id": "rla_x9y8z7w6", "ip_address": "185.220.101.6", "method": "POST", "endpoint": "/orders",         "status_code": 429, "latency_ms": 6,    "payload_size_b": 95,     "user_agent": "axios/1.4.0",                                                                                "auth_method": "bearer", "country_code": "DE", "session_id": "sess-rl1", "requests_in_session": 3},
        {"request_id": rid("rl"), "timestamp": ts(197), "user_id": "rla_x9y8z7w6", "ip_address": "185.220.101.6", "method": "POST", "endpoint": "/orders",         "status_code": 200, "latency_ms": 145,  "payload_size_b": 380,    "user_agent": "axios/1.4.0",                                                                                "auth_method": "bearer", "country_code": "DE", "session_id": "sess-rl1", "requests_in_session": 4},
        {"request_id": rid("rl"), "timestamp": ts(196), "user_id": "rla_x9y8z7w6", "ip_address": "185.220.101.7", "method": "POST", "endpoint": "/orders",         "status_code": 429, "latency_ms": 7,    "payload_size_b": 95,     "user_agent": "axios/1.4.0",                                                                                "auth_method": "bearer", "country_code": "DE", "session_id": "sess-rl1", "requests_in_session": 5},

        # Endpoint Scanning (6)
        {"request_id": rid("sc"), "timestamp": ts(180), "user_id": "scan_h1i2j3k4", "ip_address": "185.220.101.1","method": "GET",  "endpoint": "/.env",           "status_code": 404, "latency_ms": 12,   "payload_size_b": 118,    "user_agent": "Go-http-client/1.1",                                                                         "auth_method": "none",   "country_code": "XX", "session_id": "sess-sc1", "requests_in_session": 1},
        {"request_id": rid("sc"), "timestamp": ts(179), "user_id": "scan_h1i2j3k4", "ip_address": "185.220.101.1","method": "GET",  "endpoint": "/admin",          "status_code": 404, "latency_ms": 11,   "payload_size_b": 115,    "user_agent": "Go-http-client/1.1",                                                                         "auth_method": "none",   "country_code": "XX", "session_id": "sess-sc1", "requests_in_session": 2},
        {"request_id": rid("sc"), "timestamp": ts(178), "user_id": "scan_h1i2j3k4", "ip_address": "185.220.101.1","method": "GET",  "endpoint": "/graphql",        "status_code": 404, "latency_ms": 13,   "payload_size_b": 112,    "user_agent": "Go-http-client/1.1",                                                                         "auth_method": "none",   "country_code": "XX", "session_id": "sess-sc1", "requests_in_session": 3},
        {"request_id": rid("sc"), "timestamp": ts(177), "user_id": "scan_h1i2j3k4", "ip_address": "185.220.101.1","method": "GET",  "endpoint": "/backup",         "status_code": 404, "latency_ms": 10,   "payload_size_b": 110,    "user_agent": "Go-http-client/1.1",                                                                         "auth_method": "none",   "country_code": "XX", "session_id": "sess-sc1", "requests_in_session": 4},
        {"request_id": rid("sc"), "timestamp": ts(176), "user_id": "scan_h1i2j3k4", "ip_address": "185.220.101.1","method": "GET",  "endpoint": "/config",         "status_code": 404, "latency_ms": 11,   "payload_size_b": 113,    "user_agent": "Go-http-client/1.1",                                                                         "auth_method": "none",   "country_code": "XX", "session_id": "sess-sc1", "requests_in_session": 5},
        {"request_id": rid("sc"), "timestamp": ts(175), "user_id": "scan_h1i2j3k4", "ip_address": "185.220.101.1","method": "GET",  "endpoint": "/admin/tokens",   "status_code": 403, "latency_ms": 14,   "payload_size_b": 140,    "user_agent": "Go-http-client/1.1",                                                                         "auth_method": "none",   "country_code": "XX", "session_id": "sess-sc1", "requests_in_session": 6},

        # Token Abuse (3)
        {"request_id": rid("ta"), "timestamp": ts(150), "user_id": "u_admin03",    "ip_address": "91.108.4.200",  "method": "GET",  "endpoint": "/admin/users",    "status_code": 200, "latency_ms": 320,  "payload_size_b": 8400,   "user_agent": "Mozilla/5.0 (X11; Linux x86_64) Firefox/121.0",                                             "auth_method": "bearer", "country_code": "XX", "session_id": "sess-ta1", "requests_in_session": 1},
        {"request_id": rid("ta"), "timestamp": ts(142), "user_id": "u_admin03",    "ip_address": "91.108.4.200",  "method": "GET",  "endpoint": "/admin/logs",     "status_code": 200, "latency_ms": 280,  "payload_size_b": 12600,  "user_agent": "Mozilla/5.0 (X11; Linux x86_64) Firefox/121.0",                                             "auth_method": "bearer", "country_code": "XX", "session_id": "sess-ta1", "requests_in_session": 2},
        {"request_id": rid("ta"), "timestamp": ts(134), "user_id": "u_admin03",    "ip_address": "91.108.4.200",  "method": "GET",  "endpoint": "/admin/tokens",   "status_code": 200, "latency_ms": 245,  "payload_size_b": 3200,   "user_agent": "Mozilla/5.0 (X11; Linux x86_64) Firefox/121.0",                                             "auth_method": "bearer", "country_code": "XX", "session_id": "sess-ta1", "requests_in_session": 3},

        # Normal Traffic (5)
        {"request_id": rid("ok"), "timestamp": ts(120), "user_id": "u_norm_alice", "ip_address": "54.12.100.200", "method": "GET",  "endpoint": "/products",       "status_code": 200, "latency_ms": 138,  "payload_size_b": 1240,   "user_agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Safari/605.1.15",     "auth_method": "bearer", "country_code": "US", "session_id": "sess-ok1", "requests_in_session": 1},
        {"request_id": rid("ok"), "timestamp": ts(110), "user_id": "u_norm_alice", "ip_address": "54.12.100.200", "method": "POST", "endpoint": "/orders",         "status_code": 201, "latency_ms": 184,  "payload_size_b": 362,    "user_agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Safari/605.1.15",     "auth_method": "bearer", "country_code": "US", "session_id": "sess-ok1", "requests_in_session": 2},
        {"request_id": rid("ok"), "timestamp": ts(100), "user_id": "u_norm_bob",   "ip_address": "13.234.56.78",  "method": "GET",  "endpoint": "/auth/me",        "status_code": 200, "latency_ms": 95,   "payload_size_b": 480,    "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0",            "auth_method": "bearer", "country_code": "IN", "session_id": "sess-ok2", "requests_in_session": 1},
        {"request_id": rid("ok"), "timestamp": ts(90),  "user_id": "u_norm_bob",   "ip_address": "13.234.56.78",  "method": "GET",  "endpoint": "/products/search","status_code": 200, "latency_ms": 142,  "payload_size_b": 2180,   "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0",            "auth_method": "bearer", "country_code": "IN", "session_id": "sess-ok2", "requests_in_session": 2},
        {"request_id": rid("ok"), "timestamp": ts(80),  "user_id": "u_norm_carol", "ip_address": "51.68.92.10",   "method": "GET",  "endpoint": "/orders",         "status_code": 200, "latency_ms": 121,  "payload_size_b": 1840,   "user_agent": "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) Mobile/15E148",                       "auth_method": "bearer", "country_code": "GB", "session_id": "sess-ok3", "requests_in_session": 1},
    ]

    print(f"[preload] Scoring {len(records)} demo records...")
    scored = score_records(records)

    flagged = 0
    async with AsyncSessionLocal() as session:
        for r in scored:
            if r["is_flagged"]:
                session.add(AlertModel(
                    request_id   = r["request_id"],
                    timestamp    = r["timestamp"],
                    ip_address   = r["ip_address"],
                    user_id      = r["user_id"],
                    endpoint     = r["endpoint"],
                    method       = r["method"],
                    status_code  = r["status_code"],
                    threat_score = r["threat_score"],
                    threat_level = r["threat_level"],
                    if_score     = r["if_score"],
                    ae_score     = r["ae_score"],
                    country_code = r["country_code"],
                    user_agent   = r["user_agent"],
                    created_at   = datetime.utcnow().isoformat(),
                ))
                flagged += 1
        await session.commit()

    print(f"[preload] Done — {flagged}/{len(records)} records flagged and stored")


if __name__ == "__main__":
    asyncio.run(main())