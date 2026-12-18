"""
Check whether the Autoencoder's raw (pre-clip) reconstruction error
still separates real normal vs real attack traffic, even though the
clipped [0,1] score saturates at 1.0 for almost every row.

Run from the project root:
    python testbed/check_ae_raw_error.py
"""
import sys
from pathlib import Path
import numpy as np
import pandas as pd
from sklearn.metrics import roc_auc_score

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT))
from brain.features.extractor import build_feature_matrix
from brain.models.ensemble import ApexisEnsemble

raw = pd.read_csv(Path(__file__).parent / "testbed_logs_labeled.csv")
ens = ApexisEnsemble.load(str(ROOT / "brain/saved_models"))
ae = ens.ae_model

feats = build_feature_matrix(raw, include_labels=True)
y = feats["is_attack"].values

# Raw reconstruction error, BEFORE the fixed p1/p99 clip in score()
e = ae._errors(feats)

print("=" * 64)
print("Training calibration bounds (from synthetic normal data):")
print(f"  err_p1  = {ae._err_p1:.6f}")
print(f"  err_p99 = {ae._err_p99:.6f}")
print("=" * 64)

for label, mask in [("normal", y == 0), ("attack", y == 1)]:
    vals = e[mask]
    print(f"\n{label} (n={mask.sum()}): "
          f"min={vals.min():.4f}  p50={np.median(vals):.4f}  "
          f"p90={np.percentile(vals,90):.4f}  p99={np.percentile(vals,99):.4f}  "
          f"max={vals.max():.4f}")
    over99 = (vals > ae._err_p99).mean()
    print(f"  share ABOVE training p99 bound: {over99:.1%}")

auc_raw = roc_auc_score(y, e)
clipped = np.clip(e, ae._err_p1, ae._err_p99)
scaled = (clipped - ae._err_p1) / (ae._err_p99 - ae._err_p1 + 1e-9)
auc_clipped = roc_auc_score(y, scaled)

print("\n" + "=" * 64)
print(f"ROC-AUC on RAW error (no clipping)      : {auc_raw:.4f}")
print(f"ROC-AUC on CLIPPED/SCALED score (current): {auc_clipped:.4f}")
print("=" * 64)
if auc_raw - auc_clipped > 0.03:
    print("\nThe clip is destroying signal: almost every real row exceeds the")
    print("training p99 bound and gets tied at score=1.0, erasing the ranking")
    print("that the raw error still carries. A smoother calibration (e.g. a")
    print("sigmoid on z-score instead of a hard clip) would likely recover")
    print("most of this gap without retraining the network or touching test data.")
else:
    print("\nThe clip is not the main problem -- the raw error itself does not")
    print("separate normal from attack much better than the clipped score does.")
