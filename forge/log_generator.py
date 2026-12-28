"""
apexis.forge.log_generator
~~~~~~~~~~~~~~~~~~~~~~~~~~~
Core synthetic log generation engine.

Produces a realistic API gateway log dataset with:
  · Normal traffic from diverse user personas
  · Time-of-day and day-of-week traffic shaping
  · Injected attack campaigns (from attack_simulator)
  · Per-record ground truth labels (is_attack, attack_type)

Output schema
─────────────
request_id        UUID
timestamp         ISO-8601
user_id           str
ip_address        str
method            GET|POST|PUT|DELETE|PATCH
endpoint          str  (path, with {id} resolved)
status_code       int
latency_ms        int
payload_size_b    int
user_agent        str
auth_method       bearer|api_key|basic|none
country_code      ISO 3166-1 alpha-2
session_id        UUID  (groups requests in one session)
requests_in_session  int  (how many requests so far in this session)
is_attack         0|1
attack_type       str | ""
campaign_id       str | ""  (one id per attack campaign; "" for normal)
"""

import uuid
import json
import math
import random
import numpy as np
import pandas as pd
import yaml

from datetime import datetime, timedelta
from pathlib import Path
from typing import List, Dict, Any

from forge.user_behavior import (
    API_ENDPOINTS,
    sample_latency,
    sample_payload_size,
    sample_status,
)
from forge.attack_simulator import _fake_ua
from forge.attack_simulator import ATTACK_GENERATORS, ATTACK_TYPES


# ── Helpers ───────────────────────────────────────────────────────────────────

COUNTRIES = [
    ("US", 0.28), ("IN", 0.14), ("GB", 0.09), ("DE", 0.07),
    ("SG", 0.06), ("LK", 0.05), ("AU", 0.05), ("CA", 0.04),
    ("NL", 0.03), ("FR", 0.03), ("BR", 0.03), ("JP", 0.03),
    ("KR", 0.02), ("ZA", 0.02), ("AE", 0.02), ("OTHER", 0.04),
]
COUNTRY_CODES  = [c[0] for c in COUNTRIES]
COUNTRY_PROBS  = [c[1] for c in COUNTRIES]

AUTH_METHODS = ["bearer", "bearer", "bearer", "api_key", "api_key", "basic", "none"]


def _load_config(path: str = "forge/config.yaml") -> dict:
    with open(path) as f:
        return yaml.safe_load(f)


def _traffic_weight(dt: datetime, business_hours_weight: float, weekend_mult: float) -> float:
    """Return a relative traffic weight for this moment in time."""
    hour    = dt.hour
    weekday = dt.weekday()   # 0=Mon … 6=Sun

    if weekday >= 5:   # weekend
        base = 0.4
    else:
        base = 1.0

    # Business hours curve: peaks around 10–16
    if 9 <= hour <= 17:
        hour_weight = business_hours_weight
    elif 7 <= hour <= 9 or 17 <= hour <= 20:
        hour_weight = 1.5
    elif 0 <= hour <= 5:
        hour_weight = 0.15
    else:
        hour_weight = 0.6

    return base * hour_weight


def _resolve_path(path: str, rng: np.random.Generator) -> str:
    """Replace {id} placeholders with realistic values."""
    if "{id}" in path:
        return path.replace("{id}", str(rng.integers(1, 100000)))
    return path


def _rand_ip_for_country(country: str, rng: np.random.Generator) -> str:
    # Very simplified — real geo-IP would need a DB
    prefixes = {
        "US": ("54", "52"), "IN": ("13", "15"), "GB": ("51", "213"),
        "DE": ("85", "195"), "SG": ("103", "128"), "LK": ("112", "117"),
        "AU": ("203", "49"), "CA": ("24", "142"), "OTHER": ("45", "77"),
    }
    p = prefixes.get(country, prefixes["OTHER"])
    prefix = str(rng.choice(p))
    return f"{prefix}.{rng.integers(0,255)}.{rng.integers(0,255)}.{rng.integers(1,254)}"


# ── Normal traffic generation ─────────────────────────────────────────────────

NOVEL_IP_PROB = 0.05   # chance a session uses a brand-new IP instead of the
                        # user's usual pool (travel, new wifi, new device)
TRAVEL_GIVEN_NOVEL_PROB = 0.20  # of those new-IP sessions, share that are
                                # abroad (another country): ~1% of sessions
NORMAL_UNKNOWN_GEO_PROB = 0.005 # normal sessions with no geo (VPN, relay)
ATTACK_UNKNOWN_GEO_PROB = 0.10  # attack campaigns with no geo (Tor, proxies)


def _generate_session(
    user_id: str,
    user_type: str,
    start_time: datetime,
    country: str,
    rng: np.random.Generator,
    session_length: int,
    ip_pool: List[str] = None,
) -> List[Dict[str, Any]]:
    """Generate one coherent user session."""
    records      = []
    session_id   = str(uuid.uuid4())
    # Most sessions reuse one of the user's own usual IPs (home, phone,
    # office). A small fraction use a genuinely new IP, modelling normal
    # life (travel, a new wifi network, a new device) rather than
    # assigning every session a completely independent random IP -- that
    # would make a stolen token used from a foreign IP statistically
    # indistinguishable from a normal user's own next session.
    if ip_pool and rng.random() > NOVEL_IP_PROB:
        ip = str(rng.choice(ip_pool))
    else:
        # Some of these new-IP sessions are real travel abroad, so a
        # normal user is occasionally seen from another country too.
        # Without this, "request from a country that is not the user's
        # usual one" would only ever happen in attacks.
        if rng.random() < TRAVEL_GIVEN_NOVEL_PROB:
            others  = [c for c in COUNTRY_CODES if c != country]
            o_probs = np.array([p for c, p in COUNTRIES if c != country])
            country = str(rng.choice(others, p=o_probs / o_probs.sum()))
        ip = _rand_ip_for_country(country, rng)
    # A small share of normal sessions cannot be geo-located (VPNs,
    # private relays). Before this fix only attacks had country "XX",
    # which made is_unknown_geo a perfect attack label.
    if rng.random() < NORMAL_UNKNOWN_GEO_PROB:
        country = "XX"
    ua           = _fake_ua(rng, bot=(user_type == "bot"))
    auth         = str(rng.choice(AUTH_METHODS))
    t            = start_time

    # Build weighted endpoint pool for this user type
    if user_type == "admin":
        # Admins hit admin + analytics endpoints more
        ep_pool   = [ep for ep in API_ENDPOINTS if ep[2] in ("admin", "analytics", "auth")]
        ep_pool  += [ep for ep in API_ENDPOINTS if ep[2] not in ("admin", "analytics")]
    elif user_type == "bot":
        ep_pool   = [ep for ep in API_ENDPOINTS if ep[2] in ("catalogue", "infra")]
    else:
        ep_pool   = [ep for ep in API_ENDPOINTS if ep[2] not in ("admin",)]

    if not ep_pool:
        ep_pool = list(API_ENDPOINTS)

    # Re-weight by the numeric weight column
    ep_weights_num = np.array([ep[3] for ep in ep_pool], dtype=float)
    ep_probs       = ep_weights_num / ep_weights_num.sum()

    for req_num in range(session_length):
        ep_idx         = int(rng.choice(len(ep_pool), p=ep_probs))
        method, path, category, _ = ep_pool[ep_idx]
        path           = _resolve_path(path, rng)
        status         = sample_status(user_type, rng)
        latency        = sample_latency(status, rng)
        payload        = sample_payload_size(method, status, rng)

        records.append({
            "request_id":           str(uuid.uuid4()),
            "timestamp":            t.isoformat(),
            "user_id":              user_id,
            "ip_address":           ip,
            "method":               method,
            "endpoint":             path,
            "status_code":          status,
            "latency_ms":           latency,
            "payload_size_b":       payload,
            "user_agent":           ua,
            "auth_method":          auth,
            "country_code":         country,
            "session_id":           session_id,
            "requests_in_session":  req_num + 1,
            "is_attack":            0,
            "attack_type":          "",
        })

        # Inter-request gap depends on user type
        if user_type == "bot":
            gap = float(rng.uniform(0.05, 0.5))
        elif user_type == "admin":
            gap = float(rng.uniform(2.0, 30.0))
        else:
            gap = float(rng.lognormal(mean=2.5, sigma=1.2))   # ~12s median

        t += timedelta(seconds=gap)

    return records


def _generate_normal_traffic(
    n_target: int,
    start_dt: datetime,
    end_dt: datetime,
    n_users: int,
    rng: np.random.Generator,
    business_hours_weight: float,
    weekend_mult: float,
) -> List[Dict[str, Any]]:
    """Generate the bulk of normal traffic."""
    print(f"  [forge] Generating normal traffic ({n_target:,} records)...")

    total_seconds = (end_dt - start_dt).total_seconds()
    records       = []
    generated     = 0

    # Build a user roster
    user_types = (
        ["normal"] * int(n_users * 0.65) +
        ["power"]  * int(n_users * 0.20) +
        ["admin"]  * int(n_users * 0.03) +
        ["bot"]    * int(n_users * 0.12)
    )
    user_ids   = [f"u_{uuid.uuid4().hex[:10]}" for _ in range(n_users)]
    user_countries = [
        str(rng.choice(COUNTRY_CODES, p=COUNTRY_PROBS))
        for _ in range(n_users)
    ]
    # Each user gets a small persistent pool of IPs they normally use
    # (e.g. home + phone, or home + office) -- generated once per user,
    # not once per session. This is what gives a user a "usual IP" at
    # all; without it, token abuse (a stolen token used from one foreign
    # IP) looks the same as any normal user's next session.
    user_ip_pools = [
        [_rand_ip_for_country(user_countries[i], rng)
         for _ in range(int(rng.integers(1, 3)))]   # 1 or 2 usual IPs
        for i in range(n_users)
    ]

    while generated < n_target:
        # Pick a random moment in the date range
        offset   = float(rng.uniform(0, total_seconds))
        dt       = start_dt + timedelta(seconds=offset)
        weight   = _traffic_weight(dt, business_hours_weight, weekend_mult)

        # Stochastically skip based on traffic weight (thinning)
        if rng.random() > weight / business_hours_weight:
            continue

        # Pick a random user for this session
        u_idx    = int(rng.integers(0, n_users))
        uid      = user_ids[u_idx]
        utype    = user_types[min(u_idx, len(user_types) - 1)]
        country  = user_countries[u_idx]

        # Session length
        if utype == "bot":
            session_len = int(rng.integers(50, 200))
        elif utype == "admin":
            session_len = int(rng.integers(5, 30))
        else:
            session_len = int(rng.integers(1, 25))

        session_records = _generate_session(
            uid, utype, dt, country, rng, session_len,
            ip_pool=user_ip_pools[u_idx],
        )
        records.extend(session_records)
        generated += len(session_records)

        if generated % 50000 == 0:
            print(f"    {generated:,} / {n_target:,} normal records generated")

    # Also return each user's home country, so token-abuse campaigns can
    # be placed in a country that is NOT the victim's usual one.
    home_country = dict(zip(user_ids, user_countries))
    return records[:n_target], home_country


# ── Main generation entrypoint ────────────────────────────────────────────────

def generate_dataset(config_path: str = "forge/config.yaml") -> pd.DataFrame:
    cfg     = _load_config(config_path)
    seed    = cfg["generation"]["random_seed"]
    rng     = np.random.default_rng(seed)
    random.seed(seed)

    total       = cfg["generation"]["total_records"]
    attack_ratio = cfg["attacks"]["attack_ratio"]
    n_attacks   = int(total * attack_ratio)
    n_normal    = total - n_attacks

    start_dt = datetime.fromisoformat(cfg["generation"]["start_date"])
    end_dt   = datetime.fromisoformat(cfg["generation"]["end_date"])

    n_users  = cfg["users"]["total_users"]
    bh_weight = cfg["traffic"]["business_hours_weight"]
    wk_mult   = cfg["traffic"]["weekend_multiplier"]

    print(f"\n{'═'*55}")
    print(f"  APEXIS · Data Forge")
    print(f"  Target: {total:,} records  |  Attack ratio: {attack_ratio:.0%}")
    print(f"  Period: {start_dt.date()} → {end_dt.date()}")
    print(f"{'═'*55}\n")

    # ── 1. Normal traffic
    normal_records, home_country = _generate_normal_traffic(
        n_target=n_normal,
        start_dt=start_dt,
        end_dt=end_dt,
        n_users=n_users,
        rng=rng,
        business_hours_weight=bh_weight,
        weekend_mult=wk_mult,
    )

    # ── 2. Attack campaigns
    print(f"\n  [forge] Injecting attack campaigns ({n_attacks:,} records)...")
    attack_dist  = cfg["attacks"]["distribution"]
    attack_records = []

    # Build a pool of "legitimate" user IDs for token abuse & exfil
    legit_users = list({r["user_id"] for r in normal_records[:5000]})

    for attack_type, fraction in attack_dist.items():
        n_for_type = int(n_attacks * fraction)
        n_generated = 0
        generator   = ATTACK_GENERATORS[attack_type]

        while n_generated < n_for_type:
            offset   = float(rng.uniform(0, (end_dt - start_dt).total_seconds()))
            campaign_start = start_dt + timedelta(seconds=offset)

            kwargs: Dict[str, Any] = {"start_time": campaign_start, "rng": rng}

            if attack_type in ("token_abuse", "data_exfiltration"):
                kwargs["legitimate_user_id"] = str(rng.choice(legit_users))
            elif attack_type == "credential_stuffing":
                kwargs["target_users"] = legit_users

            batch = generator(**kwargs)

            # ── Campaign-level fields ────────────────────────────────────
            # Earlier version: every attack row got country "XX", its own
            # session_id, requests_in_session = 1 and auth "bearer", while
            # no normal row ever did. Those fields then worked as hidden
            # attack labels. Now they are set the way a real campaign
            # would look.

            # Geo: a real country for most campaigns; "XX" (Tor, proxies)
            # only for a minority.
            if rng.random() < ATTACK_UNKNOWN_GEO_PROB:
                c_country = "XX"
            elif attack_type == "token_abuse":
                # stolen token used from abroad: a country that is not the
                # victim's usual one
                victim_home = home_country.get(kwargs["legitimate_user_id"])
                others  = [c for c in COUNTRY_CODES if c != victim_home]
                o_probs = np.array([p for c, p in COUNTRIES if c != victim_home])
                c_country = str(rng.choice(others, p=o_probs / o_probs.sum()))
            else:
                c_country = str(rng.choice(COUNTRY_CODES, p=COUNTRY_PROBS))

            # Auth: stolen-token attacks really use bearer tokens; others
            # use the same mix of auth methods normal clients use.
            if attack_type in ("token_abuse", "data_exfiltration"):
                c_auth = "bearer"
            else:
                c_auth = str(rng.choice(AUTH_METHODS))

            # Sessions: requests from the same IP in one campaign form one
            # session, counted up like normal sessions.
            # One id per campaign, for campaign-level evaluation (how many
            # campaigns were caught, and how fast). uuid does not use the
            # numpy generator, so adding it does not change the data.
            c_campaign = str(uuid.uuid4())

            sess_ids: Dict[str, str] = {}
            sess_counts: Dict[str, int] = {}
            for r in batch:
                ip = r["ip_address"]
                if ip not in sess_ids:
                    sess_ids[ip] = str(uuid.uuid4())
                    sess_counts[ip] = 0
                sess_counts[ip] += 1
                r["session_id"] = sess_ids[ip]
                r["requests_in_session"] = sess_counts[ip]
                r["country_code"] = c_country
                r["auth_method"] = c_auth
                r["campaign_id"] = c_campaign

            attack_records.extend(batch)
            n_generated += len(batch)

        print(f"    ✓ {attack_type:<25}  {n_generated:>6,} records")

    # ── 3. Merge, sort, finalise
    print(f"\n  [forge] Merging and sorting {total:,} records by timestamp...")
    all_records = normal_records + attack_records
    df = pd.DataFrame(all_records)
    # format="ISO8601": isoformat() drops ".ffffff" when microseconds are 0,
    # so the strings are not all the same shape.
    df["timestamp"] = pd.to_datetime(df["timestamp"], format="ISO8601")
    df = df.sort_values("timestamp").reset_index(drop=True)

    # Ensure column order
    cols = [
        "request_id", "timestamp", "user_id", "ip_address",
        "method", "endpoint", "status_code", "latency_ms",
        "payload_size_b", "user_agent", "auth_method", "country_code",
        "session_id", "requests_in_session", "is_attack", "attack_type",
        "campaign_id",
    ]
    df["campaign_id"] = df["campaign_id"].fillna("")   # "" for normal traffic
    df = df[cols]

    print(f"  [forge] Dataset shape: {df.shape}")
    print(f"  [forge] Attack records: {df['is_attack'].sum():,} ({df['is_attack'].mean():.1%})\n")

    return df


def save_dataset(df: pd.DataFrame, cfg: dict):
    raw_path    = Path(cfg["output"]["raw_file"])
    sample_path = Path(cfg["output"]["sample_file"])
    stats_path  = Path(cfg["output"]["stats_file"])

    raw_path.parent.mkdir(parents=True, exist_ok=True)
    sample_path.parent.mkdir(parents=True, exist_ok=True)

    # Full dataset
    df.to_csv(raw_path, index=False)
    print(f"  ✓ Full dataset saved  → {raw_path}")

    # 5K sample (committed to repo)
    df.sample(n=min(5000, len(df)), random_state=42).to_csv(sample_path, index=False)
    print(f"  ✓ Sample saved        → {sample_path}")

    # Generation stats
    stats = {
        "total_records":     len(df),
        "attack_records":    int(df["is_attack"].sum()),
        "normal_records":    int((df["is_attack"] == 0).sum()),
        "attack_ratio":      float(df["is_attack"].mean()),
        "attack_breakdown":  df[df["is_attack"]==1]["attack_type"].value_counts().to_dict(),
        "status_distribution": df["status_code"].value_counts().to_dict(),
        "date_range":        {
            "start": str(df["timestamp"].min()),
            "end":   str(df["timestamp"].max()),
        },
        "unique_users":      int(df["user_id"].nunique()),
        "unique_ips":        int(df["ip_address"].nunique()),
        "unique_endpoints":  int(df["endpoint"].nunique()),
        "method_distribution": df["method"].value_counts().to_dict(),
    }
    with open(stats_path, "w") as f:
        json.dump(stats, f, indent=2, default=str)
    print(f"  ✓ Stats saved         → {stats_path}")

    return stats