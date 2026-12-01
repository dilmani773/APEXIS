"""
Evaluate your ALREADY-TRAINED (synthetic-data) APEXIS models on real testbed data.

This is a zero-shot generalization test: no retraining. It answers the
question "do models trained on synthetic data still work on real traffic?"

Place this file in a `testbed/` folder inside your APEXIS project root
(alongside brain/, data/, etc.), put testbed_logs_labeled.csv in the same
testbed/ folder, then run from the project root:

    python testbed/evaluate_real_testbed.py
"""

import sys
from pathlib import Path
import pandas as pd

# project root is one level up from this file's folder (testbed/)
sys.path.insert(0, str(Path(__file__).parent.parent))

from brain.features.extractor import build_feature_matrix
from brain.models.ensemble import ApexisEnsemble

RAW_PATH = Path(__file__).parent / "testbed_logs_labeled.csv"
MODEL_DIR = "brain/saved_models"  # your already-trained models from train.py

print(f"[eval-real] Loading real testbed logs from {RAW_PATH}...")
df = pd.read_csv(RAW_PATH)
print(f"  Loaded {len(df):,} real rows")
print(f"  Attack rate: {df['is_attack'].mean():.1%}")

print("\n[eval-real] Building feature matrix (same pipeline as synthetic data)...")
features = build_feature_matrix(df, include_labels=True)

print(f"\n[eval-real] Loading already-trained ensemble from {MODEL_DIR}...")
ensemble = ApexisEnsemble.load(MODEL_DIR)

print("\n[eval-real] Evaluating on REAL data (models never saw this data or anything like it)...")
results = ensemble.evaluate(features)

print("\n" + "=" * 60)
print("  This result shows how well synthetic-trained models")
print("  generalize to real, tool-generated attack traffic.")
print("=" * 60)