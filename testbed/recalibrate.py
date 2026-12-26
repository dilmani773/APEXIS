"""
Recalibrate: refit Isolation Forest and Autoencoder using the FIXED
isolation_forest.py / autoencoder.py (which now store proper calibration
bounds from the training distribution instead of recomputing them from
whatever batch is scored).

This reuses your already-validated ensemble weights (w_if=0.30) and the
same chronological train/test split as before -- no need to redo the
blocked temporal CV weight search, since that logic is unaffected by
this fix.

Run from your project root (C:\\Users\\WW\\Desktop\\APEXIS\\APEXIS):
    python testbed/recalibrate.py
"""
import sys, json
from pathlib import Path
import pandas as pd

sys.path.insert(0, str(Path(__file__).parent.parent))

from brain.models.isolation_forest import ApexisIsolationForest
from brain.models.autoencoder import ApexisAutoencoder
from brain.models.ensemble import ApexisEnsemble

FEATURES_PATH = "data/processed/feature_matrix.parquet"
OUT_DIR = "brain/saved_models"
TEST_FRAC = 0.20
W_IF = 0.30   # selected by 4-fold blocked temporal CV in brain/train.py (Dec 2026 data)
W_AE = 0.70
SEED = 42
EPOCHS = 30

print(f"[recalibrate] Loading feature matrix from {FEATURES_PATH}...")
df = pd.read_parquet(FEATURES_PATH)
df = df.sort_values("ts").reset_index(drop=True)
print(f"  Loaded {len(df):,} records")

n = len(df)
test_start = int(n * (1 - TEST_FRAC))
trainval_df = df.iloc[:test_start].reset_index(drop=True)
test_df     = df.iloc[test_start:].reset_index(drop=True)
print(f"  Train+val: {len(trainval_df):,} rows | Test: {len(test_df):,} rows")

print("\n[recalibrate] Refitting Isolation Forest (now with fixed calibration)...")
if_model = ApexisIsolationForest(n_estimators=200, contamination=0.08, random_state=SEED)
if_model.fit(trainval_df)

print("\n[recalibrate] Refitting Autoencoder (now with fixed calibration)...")
ae_model = ApexisAutoencoder(epochs=EPOCHS, batch_size=2048, lr=1e-3, random_state=SEED)
ae_model.fit(trainval_df)

ensemble = ApexisEnsemble(w_if=W_IF, w_ae=W_AE)
ensemble.if_model, ensemble.ae_model, ensemble.is_trained = if_model, ae_model, True

print("\n[recalibrate] Verifying on SYNTHETIC test set (should closely match prior results)...")
results = ensemble.evaluate(test_df)

print(f"\n[recalibrate] Saving recalibrated models to {OUT_DIR}...")
ensemble.save(OUT_DIR)

with open(Path(OUT_DIR) / "eval_results_recalibrated.json", "w") as f:
    json.dump(results, f, indent=2, default=str)

print("\n" + "=" * 60)
print("  Recalibration complete. Models saved with fixed bounds.")
print("  Next: re-run testbed/evaluate_real_testbed.py to see the")
print("  updated real-data numbers.")
print("=" * 60)