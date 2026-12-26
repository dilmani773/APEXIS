"""
Diagnostic: why are some rows of one attack type missed?

Compares, on the synthetic held-out test set at the operating threshold:
  - rows of that attack type the ensemble CATCHES
  - rows it MISSES
  - NORMAL rows that look similar (for bot_scraping: normal rows with a
    bot user agent, i.e. "good bots" such as partner integrations)

Run from your project root, for example:
    python testbed\\diag_missed_attack.py bot_scraping
"""
import sys
from pathlib import Path
import numpy as np
import pandas as pd

sys.path.insert(0, str(Path(__file__).parent.parent))

from brain.models.ensemble import ApexisEnsemble

ATTACK = sys.argv[1] if len(sys.argv) > 1 else "bot_scraping"
SAVED_DIR = "brain/saved_models"
FEATURES_PATH = "data/processed/feature_matrix.parquet"
RAW_PATH = "data/raw/apexis_logs.csv"
TEST_FRAC = 0.20

print(f"[diag] Attack type: {ATTACK}")
ensemble = ApexisEnsemble.load(SAVED_DIR)
df = pd.read_parquet(FEATURES_PATH).sort_values("ts").reset_index(drop=True)
test_df = df.iloc[int(len(df) * (1 - TEST_FRAC)):].reset_index(drop=True)

res = ensemble.evaluate(test_df)
thr = res["Ensemble"]["best_threshold"]
test_df["score"] = ensemble.score(test_df)

raw = pd.read_csv(RAW_PATH, usecols=["request_id", "timestamp", "ip_address", "session_id"])
raw["ts"] = pd.to_datetime(raw["timestamp"], format="ISO8601")
raw = raw.sort_values(["session_id", "ts"], kind="mergesort")
raw["pos_in_session"] = raw.groupby("session_id").cumcount()
raw["session_len"] = raw.groupby("session_id")["request_id"].transform("count")
test_df = test_df.merge(raw[["request_id", "pos_in_session", "session_len"]],
                        on="request_id", how="left")

att = test_df[test_df["attack_type"] == ATTACK].copy()
att["caught"] = att["score"] >= thr
normal = test_df[test_df["is_attack"] == 0]
if ATTACK == "bot_scraping":
    look_alike = normal[normal["is_bot_ua"] == 1]
    look_name = "normal_bot"
else:
    look_alike = normal
    look_name = "normal"

print(f"\n  Threshold: {thr:.3f}")
print(f"  {ATTACK} rows: {len(att)}  caught: {int(att['caught'].sum())}  "
      f"missed: {int((~att['caught']).sum())}")
print(f"  {look_name} rows: {len(look_alike)}  "
      f"flagged as attack: {(look_alike['score'] >= thr).mean():.4f}")

cols = ["score", "ip_60s_req_count", "ip_300s_req_count", "ip_3600s_req_count",
        "us_300s_req_count", "requests_in_session", "latency_ms",
        "ip_60s_mean_latency", "ip_300s_mean_latency", "is_2xx", "is_4xx",
        "ip_300s_404_rate", "ip_300s_429_rate", "is_bot_ua", "ep_sensitivity",
        "is_unknown_geo", "is_foreign_country_for_user", "is_home_ip_deviation",
        "pos_in_session", "session_len"]

print(f"\n  Mean feature value:")
print(f"  {'feature':<28} {'caught':>10} {'missed':>10} {look_name:>11}")
for c in cols:
    a = att.loc[att["caught"], c].mean()
    b = att.loc[~att["caught"], c].mean()
    n = look_alike[c].mean()
    print(f"  {c:<28} {a:>10.3f} {b:>10.3f} {n:>11.3f}")

print("\n  Recall by position inside the session:")
pbins = [-1, 10, 50, 100, 300, 10**9]
plabels = ["0-10", "11-50", "51-100", "101-300", "300+"]
att["pos_bin"] = pd.cut(att["pos_in_session"], bins=pbins, labels=plabels)
print(att.groupby("pos_bin", observed=True)["caught"].agg(["count", "mean"]).to_string())

print("\n[diag] Done.")
