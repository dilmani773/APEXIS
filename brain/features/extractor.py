"""
apexis.brain.features.extractor
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
Transforms raw API log records into ML-ready feature vectors.

Feature groups
──────────────
A) Request-level   — per-row signals (status, method, endpoint, latency, payload)
B) IP rolling      — per-IP aggregates over 60s / 300s / 3600s windows
C) User rolling    — per-user aggregates over 300s / 3600s windows
D) Temporal        — hour, day-of-week, circular encoding, night/business flags
"""

import numpy as np
import pandas as pd
from pathlib import Path

# ── Domain knowledge: how sensitive is each endpoint? ────────────────────────
ENDPOINT_SENSITIVITY = {
    "/auth/login":           0.90,
    "/auth/reset-password":  0.95,
    "/users/export":         1.00,
    "/payments/all":         1.00,
    "/admin/tokens":         1.00,
    "/admin/users":          0.90,
    "/admin/logs":           0.85,
    "/admin/config":         0.95,
    "/analytics/revenue":    0.80,
    "/analytics/users":      0.75,
    "/payments/refund":      0.70,
    "/payments/initiate":    0.60,
    "/auth/refresh":         0.50,
    "/auth/me":              0.30,
    "/products":             0.10,
    "/health":               0.05,
}

BOT_UA_STRINGS = [
    "python-requests", "go-http-client", "curl/", "scrapy",
    "java/", "axios/", "okhttp", "wget", "libwww", "bot",
]

METHOD_RISK = {"DELETE": 0.8, "PUT": 0.5, "POST": 0.4, "PATCH": 0.4, "GET": 0.1}


def _ep_sensitivity(ep: str) -> float:
    import re
    clean = re.sub(r'/\d+', '/{id}', ep).split('?')[0]
    if clean in ENDPOINT_SENSITIVITY:
        return ENDPOINT_SENSITIVITY[clean]
    for k, v in ENDPOINT_SENSITIVITY.items():
        if clean.startswith(k.rstrip('/{id}')):
            return v
    return 0.20


def _is_bot_ua(ua: str) -> int:
    low = ua.lower()
    return int(any(b in low for b in BOT_UA_STRINGS))


# ── A) Request-level features ─────────────────────────────────────────────────

def _request_features(df: pd.DataFrame) -> pd.DataFrame:
    f = pd.DataFrame(index=df.index)

    # Raw numerics
    f["latency_ms"]          = df["latency_ms"]
    f["payload_size_b"]      = df["payload_size_b"]
    f["requests_in_session"] = df["requests_in_session"]

    # Log-transforms (reduce right skew)
    f["log_latency"]  = np.log1p(df["latency_ms"])
    f["log_payload"]  = np.log1p(df["payload_size_b"])

    # Status code signals
    f["is_2xx"]  = df["status_code"].between(200, 299).astype(int)
    f["is_4xx"]  = df["status_code"].between(400, 499).astype(int)
    f["is_5xx"]  = df["status_code"].between(500, 599).astype(int)
    f["is_401"]  = (df["status_code"] == 401).astype(int)
    f["is_403"]  = (df["status_code"] == 403).astype(int)
    f["is_404"]  = (df["status_code"] == 404).astype(int)
    f["is_429"]  = (df["status_code"] == 429).astype(int)

    # Method risk
    f["method_risk"]  = df["method"].map(METHOD_RISK).fillna(0.2)
    f["is_delete"]    = (df["method"] == "DELETE").astype(int)
    f["is_post"]      = (df["method"] == "POST").astype(int)

    # Endpoint signals
    f["ep_sensitivity"]   = df["endpoint"].apply(_ep_sensitivity)
    f["is_auth_ep"]       = df["endpoint"].str.contains("/auth/",    na=False).astype(int)
    f["is_admin_ep"]      = df["endpoint"].str.contains("/admin/",   na=False).astype(int)
    f["is_export_ep"]     = df["endpoint"].str.contains("export|/all", na=False).astype(int)
    f["endpoint_depth"]   = df["endpoint"].str.count("/")

    # User-agent
    f["is_bot_ua"]        = df["user_agent"].apply(_is_bot_ua)

    # Auth & geo
    f["is_no_auth"]       = (df["auth_method"] == "none").astype(int)
    f["is_unknown_geo"]   = (df["country_code"] == "XX").astype(int)

    return f


# ── B & C) Rolling window features ───────────────────────────────────────────

def _rolling_stats(
    df: pd.DataFrame,
    group_col: str,
    windows: list,
) -> pd.DataFrame:
    """
    For each row, compute stats for that group_col entity
    over the past W seconds.

    Uses pandas time-based rolling on a sorted, timestamp-indexed frame.
    """
    tmp = df[["ts", group_col, "status_code", "latency_ms"]].copy()
    tmp = tmp.set_index("ts").sort_index()

    frames = []
    for w_sec in windows:
        w     = f"{w_sec}s"
        label = f"{group_col[:2]}_{w_sec}s"   # ip_60s / us_300s
        grp   = tmp.groupby(group_col)

        req_count    = grp["status_code"].transform(lambda x: x.rolling(w).count())
        rate_401     = grp["status_code"].transform(lambda x: (x == 401).rolling(w).mean())
        rate_403     = grp["status_code"].transform(lambda x: (x == 403).rolling(w).mean())
        rate_404     = grp["status_code"].transform(lambda x: (x == 404).rolling(w).mean())
        rate_429     = grp["status_code"].transform(lambda x: (x == 429).rolling(w).mean())
        mean_latency = grp["latency_ms"].transform(lambda x: x.rolling(w).mean())

        frame = pd.DataFrame({
            f"{label}_req_count":    req_count.values,
            f"{label}_401_rate":     rate_401.values,
            f"{label}_403_rate":     rate_403.values,
            f"{label}_404_rate":     rate_404.values,
            f"{label}_429_rate":     rate_429.values,
            f"{label}_mean_latency": mean_latency.values,
        }, index=df.index)

        frames.append(frame)

    return pd.concat(frames, axis=1).fillna(0)


def _unique_ips_per_user(df: pd.DataFrame, windows: list) -> pd.DataFrame:
    """
    Count distinct IPs per user in each rolling window.
    High value = same user_id accessed from many IPs = token abuse signal.
    Uses integer-encoded IPs so rolling.apply gets numeric data.
    """
    tmp = df[["ts", "user_id", "ip_address"]].copy()
    tmp["ip_int"] = tmp["ip_address"].astype("category").cat.codes.astype(float)
    tmp = tmp.set_index("ts").sort_index()

    frames = []
    for w_sec in windows:
        w     = f"{w_sec}s"
        label = f"us_{w_sec}s"
        unique_ips = (
            tmp.groupby("user_id")["ip_int"]
               .transform(lambda x: x.rolling(w).apply(lambda s: len(set(s)), raw=True))
        )
        frames.append(pd.DataFrame(
            {f"{label}_unique_ips": unique_ips.values},
            index=df.index,
        ))

    return pd.concat(frames, axis=1).fillna(1)


# ── D) Temporal features ──────────────────────────────────────────────────────

def _temporal_features(df: pd.DataFrame) -> pd.DataFrame:
    ts = df["ts"] if "ts" in df.columns else pd.to_datetime(df["timestamp"])
    f  = pd.DataFrame(index=df.index)

    f["hour"]        = ts.dt.hour
    f["day_of_week"] = ts.dt.dayofweek
    f["is_weekend"]  = (ts.dt.dayofweek >= 5).astype(int)
    f["is_night"]    = ((ts.dt.hour < 6) | (ts.dt.hour >= 22)).astype(int)
    f["is_business"] = (
        ts.dt.hour.between(9, 17) & (ts.dt.dayofweek < 5)
    ).astype(int)
    # Circular encoding — midnight close to 23:00
    f["hour_sin"]    = np.sin(2 * np.pi * ts.dt.hour / 24)
    f["hour_cos"]    = np.cos(2 * np.pi * ts.dt.hour / 24)

    return f


# ── Master builder ────────────────────────────────────────────────────────────

def build_feature_matrix(
    df: pd.DataFrame,
    include_labels: bool = True,
    save_path: str = None,
) -> pd.DataFrame:
    print("\n[brain] Building feature matrix...")
    print(f"  Input: {df.shape[0]:,} records, {df.shape[1]} raw columns")

    df = df.copy()
    df["ts"] = pd.to_datetime(df["timestamp"])
    df = df.sort_values("ts").reset_index(drop=True)

    print("  [extractor] A. Request-level features...")
    req_f  = _request_features(df)

    print("  [extractor] B. IP rolling windows (60s / 300s / 3600s)...")
    ip_f   = _rolling_stats(df, "ip_address", [60, 300, 3600])

    print("  [extractor] C. User rolling windows (300s / 3600s)...")
    user_f = _rolling_stats(df, "user_id", [300, 3600])

    print("  [extractor] C2. Unique IPs per user...")
    uip_f  = _unique_ips_per_user(df, [300, 3600])

    print("  [extractor] D. Temporal features...")
    temp_f = _temporal_features(df)

    features = pd.concat([req_f, ip_f, user_f, uip_f, temp_f], axis=1)

    if include_labels:
        features["ts"] = df["ts"].values
        features["is_attack"]   = df["is_attack"].values
        features["attack_type"] = df["attack_type"].fillna("").values
        features["request_id"]  = df["request_id"].values

    feat_cols = [c for c in features.columns
                 if c not in {"is_attack", "attack_type", "request_id"}]

    print(f"\n  [OK] Feature matrix: {features.shape}")
    print(f"  [OK] Feature count : {len(feat_cols)}")
    print(f"  [OK] Features      : {feat_cols}")

    if save_path:
        Path(save_path).parent.mkdir(parents=True, exist_ok=True)
        features.to_parquet(save_path, index=False)
        print(f"  [OK] Saved -> {save_path}")

    return features