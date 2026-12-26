"""
Diagnostic: why are some token_abuse rows still missed?

Compares token_abuse rows the ensemble CATCHES vs MISSES at the operating
threshold, on the synthetic held-out test set. Joins back to the raw logs
to add context the feature matrix does not keep (user history size,
position inside the attack burst).

Run from your project root:
    python testbed\\diag_missed_token_abuse.py
"""
import sys
from pathlib import Path
import numpy as np
import pandas as pd

sys.path.insert(0, str(Path(__file__).parent.parent))

from brain.models.ensemble import ApexisEnsemble

SAVED_DIR = "brain/saved_models"
FEATURES_PATH = "data/processed/feature_matrix.parquet"
RAW_PATH = "data/raw/apexis_logs.csv"
TEST_FRAC = 0.20

print("[diag] Loading ensemble and data...")
ensemble = ApexisEnsemble.load(SAVED_DIR)
df = pd.read_parquet(FEATURES_PATH).sort_values("ts").reset_index(drop=True)
test_start = int(len(df) * (1 - TEST_FRAC))
test_df = df.iloc[test_start:].reset_index(drop=True)

res = ensemble.evaluate(test_df)
thr = res["Ensemble"]["best_threshold"]
test_df["score"] = ensemble.score(test_df)

# ── Context from raw logs ────────────────────────────────────────────────────
raw = pd.read_csv(RAW_PATH, usecols=["request_id", "timestamp", "user_id", "ip_address"])
raw["ts"] = pd.to_datetime(raw["timestamp"])
raw = raw.sort_values(["user_id", "ts"], kind="mergesort")
# how many requests this user made BEFORE this one (whole history, train+test)
raw["prior_user_requests"] = raw.groupby("user_id").cumcount()
# position of this row inside its (user, ip) run: 0 = first time this pair seen
raw["pos_in_user_ip"] = raw.groupby(["user_id", "ip_address"]).cumcount()
raw = raw[["request_id", "prior_user_requests", "pos_in_user_ip"]]

ta = test_df[test_df["attack_type"] == "token_abuse"].merge(raw, on="request_id", how="left")
ta["caught"] = ta["score"] >= thr

print(f"\n  Threshold: {thr:.3f}")
print(f"  token_abuse rows: {len(ta)}  caught: {int(ta['caught'].sum())}  "
      f"missed: {int((~ta['caught']).sum())}")

cols = ["score", "is_home_ip_deviation", "is_new_ip_for_user", "is_unknown_geo",
        "us_300s_unique_ips", "us_3600s_unique_ips", "us_3600s_req_count",
        "ep_sensitivity", "is_401", "is_403", "prior_user_requests", "pos_in_user_ip"]

print("\n  Mean feature value, CAUGHT vs MISSED:")
print(f"  {'feature':<24} {'caught':>10} {'missed':>10}")
for c in cols:
    a = ta.loc[ta["caught"], c].mean()
    b = ta.loc[~ta["caught"], c].mean()
    print(f"  {c:<24} {a:>10.4f} {b:>10.4f}")

print("\n  Missed rows by is_home_ip_deviation value:")
print(ta.loc[~ta["caught"], "is_home_ip_deviation"].value_counts().to_string())

print("\n  Recall by user history size before the request:")
bins = [-1, 2, 10, 30, 100, 10**9]
labels = ["0-2", "3-10", "11-30", "31-100", "100+"]
ta["hist_bin"] = pd.cut(ta["prior_user_requests"], bins=bins, labels=labels)
print(ta.groupby("hist_bin", observed=True)["caught"].agg(["count", "mean"]).to_string())

print("\n  Recall by position inside the attack burst (same user + same IP):")
pbins = [-1, 0, 10, 30, 60, 10**9]
plabels = ["first", "1-10", "11-30", "31-60", "60+"]
ta["pos_bin"] = pd.cut(ta["pos_in_user_ip"], bins=pbins, labels=plabels)
print(ta.groupby("pos_bin", observed=True)["caught"].agg(["count", "mean"]).to_string())

print("\n[diag] Done.")
