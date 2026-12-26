"""
per_attack_metrics.py

Computes, at the ensemble's chosen operating threshold:
  - detection rate (recall) for EACH attack type separately
  - overall false positive rate (FPR) on normal traffic
on both the synthetic held-out test set and the real Round 3 testbed data.

This is different from the "mean anomaly score by attack type" already in
Table II: a mean score does not say how many of that attack type actually
get flagged at the threshold you would run in production. This script
reports that directly.

Run from your project root (C:\\Users\\WW\\Desktop\\Projects\\APEXIS\\APEXIS):
    python testbed/per_attack_metrics.py
"""
import sys
from pathlib import Path
import numpy as np
import pandas as pd

sys.path.insert(0, str(Path(__file__).parent.parent))

from brain.models.ensemble import ApexisEnsemble
from brain.features.extractor import build_feature_matrix

SAVED_DIR = "brain/saved_models"
FEATURES_PATH = "data/processed/feature_matrix.parquet"
TEST_FRAC = 0.20
REAL_LOGS_PATH = Path("testbed/testbed_logs_labeled.csv")


def report(name, df, ensemble, threshold):
    scores = ensemble.score(df)
    pred = (scores >= threshold).astype(int)
    y = df["is_attack"].values

    normal_mask = y == 0
    fpr = float((pred[normal_mask] == 1).mean()) if normal_mask.sum() else float("nan")

    print(f"\n{'='*60}")
    print(f"  {name}  (threshold={threshold:.3f})")
    print(f"{'='*60}")
    print(f"  Overall false positive rate (normal flagged as attack): {fpr:.4f}  "
          f"({int((pred[normal_mask]==1).sum())}/{int(normal_mask.sum())})")

    if "attack_type" in df.columns:
        print(f"\n  {'Attack type':<22} {'n':>7} {'Recall':>8}")
        print(f"  {'-'*22} {'-'*7} {'-'*8}")
        for at in sorted(df.loc[y == 1, "attack_type"].unique()):
            if at == "":
                continue
            m = (df["attack_type"] == at) & (y == 1)
            n = int(m.sum())
            if n == 0:
                continue
            rec = float((pred[m] == 1).mean())
            print(f"  {at:<22} {n:>7} {rec:>8.4f}")


print("[per-attack] Loading ensemble...")
ensemble = ApexisEnsemble.load(SAVED_DIR)

print("[per-attack] Loading synthetic feature matrix...")
df = pd.read_parquet(FEATURES_PATH)
df = df.sort_values("ts").reset_index(drop=True)
n = len(df)
test_start = int(n * (1 - TEST_FRAC))
test_df = df.iloc[test_start:].reset_index(drop=True)

synth_results = ensemble.evaluate(test_df)  # reuses existing best-threshold logic, also prints its own table
synth_threshold = synth_results["Ensemble"]["best_threshold"]
report("SYNTHETIC HELD-OUT TEST SET", test_df, ensemble, synth_threshold)

if REAL_LOGS_PATH.exists():
    print("\n[per-attack] Loading real Round 3 testbed logs...")
    raw = pd.read_csv(REAL_LOGS_PATH)
    real_df = build_feature_matrix(raw, include_labels=True)
    real_results = ensemble.evaluate(real_df)
    real_threshold = real_results["Ensemble"]["best_threshold"]
    report("REAL TESTBED DATA (Round 3)", real_df, ensemble, real_threshold)
else:
    print(f"\n[per-attack] {REAL_LOGS_PATH} not found, skipping real-data table.")

print("\n[per-attack] Done.")
