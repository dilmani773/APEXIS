"""
add_baselines.py

Adds two classic unsupervised baselines (One-Class SVM and Local Outlier
Factor) to the existing synthetic held-out evaluation, and re-reports the
individually saved Isolation Forest and Autoencoder numbers alongside them,
so the paper's Table I can show every detector side by side.

Trained on NORMAL rows only, same convention as the Autoencoder, and using
the SAME chronological train/test split as recalibrate.py (TEST_FRAC=0.20).

One-Class SVM does not scale to hundreds of thousands of rows (its training
cost grows roughly quadratically to cubically with sample count), so both
new baselines are fit on a fixed random SUBSAMPLE of the normal training
rows (default 30,000, seed 42). This is a standard, documented practical
necessity for this class of model, not a shortcut specific to this project.
Evaluation is still done on the full held-out test set, same as the other
two models, so the ROC-AUC/AvgPrec/F1 numbers are directly comparable.

Run from your project root (C:\\Users\\WW\\Desktop\\Projects\\APEXIS\\APEXIS):
    python testbed/add_baselines.py
"""
import sys, json, time
from pathlib import Path
import numpy as np
import pandas as pd

sys.path.insert(0, str(Path(__file__).parent.parent))

from sklearn.svm import OneClassSVM
from sklearn.neighbors import LocalOutlierFactor
from sklearn.preprocessing import RobustScaler
from sklearn.metrics import roc_auc_score, average_precision_score, precision_recall_curve

from brain.models.isolation_forest import ApexisIsolationForest
from brain.models.autoencoder import ApexisAutoencoder

FEATURES_PATH = "data/processed/feature_matrix.parquet"
SAVED_DIR = "brain/saved_models"
TEST_FRAC = 0.20
SEED = 42
SUBSAMPLE_N = 30000

def feat_cols(df):
    exclude = {"is_attack", "attack_type", "request_id", "ts"}
    return [c for c in df.columns
            if c not in exclude and pd.api.types.is_numeric_dtype(df[c])]

def best_f1_and_metrics(y, scores):
    prec, rec, thr = precision_recall_curve(y, scores)
    f1 = 2 * prec * rec / (prec + rec + 1e-8)
    bi = np.argmax(f1)
    best_thr = float(thr[bi]) if bi < len(thr) else 0.5
    roc = roc_auc_score(y, scores)
    ap = average_precision_score(y, scores)
    return dict(roc_auc=round(roc, 4), avg_precision=round(ap, 4),
                best_f1=round(float(f1[bi]), 4), best_threshold=round(best_thr, 4))

print("[baselines] Loading feature matrix...")
df = pd.read_parquet(FEATURES_PATH)
df = df.sort_values("ts").reset_index(drop=True)
n = len(df)
test_start = int(n * (1 - TEST_FRAC))
trainval_df = df.iloc[:test_start].reset_index(drop=True)
test_df = df.iloc[test_start:].reset_index(drop=True)
print(f"  Train+val: {len(trainval_df):,} rows | Test: {len(test_df):,} rows")

cols = feat_cols(df)
normal_train = trainval_df[trainval_df["is_attack"] == 0].reset_index(drop=True)
print(f"  Normal training rows available: {len(normal_train):,}")

rng = np.random.RandomState(SEED)
if len(normal_train) > SUBSAMPLE_N:
    idx = rng.choice(len(normal_train), size=SUBSAMPLE_N, replace=False)
    sub = normal_train.iloc[idx].reset_index(drop=True)
else:
    sub = normal_train
print(f"  Using {len(sub):,} normal rows (subsampled, seed={SEED}) to fit OCSVM/LOF")

scaler = RobustScaler()
X_train = scaler.fit_transform(sub[cols].values.astype(np.float32))
X_test = scaler.transform(test_df[cols].values.astype(np.float32))
y_test = test_df["is_attack"].values

results = {}

print("\n[baselines] Fitting One-Class SVM (this can take a few minutes)...")
t0 = time.time()
ocsvm = OneClassSVM(kernel="rbf", nu=0.08, gamma="scale")
ocsvm.fit(X_train)
print(f"  Done in {time.time()-t0:.1f}s")
raw = ocsvm.decision_function(X_test)   # higher = more normal
ocsvm_scores = -raw  # flip: higher = more anomalous
lo, hi = ocsvm_scores.min(), ocsvm_scores.max()
ocsvm_scores_norm = (ocsvm_scores - lo) / (hi - lo + 1e-9)
results["OneClassSVM"] = best_f1_and_metrics(y_test, ocsvm_scores_norm)
print(f"  OneClassSVM: {results['OneClassSVM']}")

print("\n[baselines] Fitting Local Outlier Factor (novelty mode)...")
t0 = time.time()
lof = LocalOutlierFactor(n_neighbors=20, novelty=True, contamination=0.08)
lof.fit(X_train)
print(f"  Done in {time.time()-t0:.1f}s")
raw = lof.score_samples(X_test)  # higher = more normal
lof_scores = -raw
lo, hi = lof_scores.min(), lof_scores.max()
lof_scores_norm = (lof_scores - lo) / (hi - lo + 1e-9)
results["LocalOutlierFactor"] = best_f1_and_metrics(y_test, lof_scores_norm)
print(f"  LocalOutlierFactor: {results['LocalOutlierFactor']}")

print("\n[baselines] Loading saved Isolation Forest and Autoencoder for side-by-side comparison...")
if_model = ApexisIsolationForest.load(f"{SAVED_DIR}/isolation_forest.pkl")
ae_model = ApexisAutoencoder.load(f"{SAVED_DIR}/autoencoder.pkl")
results["IsolationForest"] = best_f1_and_metrics(y_test, if_model.score(test_df))
results["Autoencoder"] = best_f1_and_metrics(y_test, ae_model.score(test_df))

print("\n" + "=" * 64)
print(f"  {'Model':<20} {'ROC-AUC':>9} {'AvgPrec':>9} {'F1':>9}")
print("-" * 64)
for name in ["IsolationForest", "Autoencoder", "OneClassSVM", "LocalOutlierFactor"]:
    r = results[name]
    print(f"  {name:<20} {r['roc_auc']:>9.4f} {r['avg_precision']:>9.4f} {r['best_f1']:>9.4f}")
print("=" * 64)

out_path = Path(SAVED_DIR) / "baseline_comparison.json"
with open(out_path, "w") as f:
    json.dump(results, f, indent=2)
print(f"\n[baselines] Saved results to {out_path}")
