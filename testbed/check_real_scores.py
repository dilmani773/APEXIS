"""
Compare score distributions for normal vs attack rows on the REAL testbed.
Run from the project root:   python testbed/check_real_scores.py
(Copy this file into the testbed folder first.)
"""
import sys
from pathlib import Path
import numpy as np
import pandas as pd
from sklearn.metrics import roc_auc_score

sys.path.insert(0, str(Path(__file__).parent.parent))
from brain.features.extractor import build_feature_matrix
from brain.models.ensemble import ApexisEnsemble

df = pd.read_csv(Path(__file__).parent / "testbed_logs_labeled.csv")
feats = build_feature_matrix(df, include_labels=True)
ens = ApexisEnsemble.load("brain/saved_models")
y = feats["is_attack"].values

scores = {
    "Isolation Forest": ens.if_model.score(feats),
    "Autoencoder":      ens.ae_model.score(feats),
    "Ensemble":         ens.score(feats),
}
print(f"rows={len(y):,}  attacks={int(y.sum())}")
for name, s in scores.items():
    s = np.asarray(s)
    print(f"\n{name}")
    print(f"  ROC-AUC           : {roc_auc_score(y, s):.4f}")
    print(f"  mean  normal/attack: {s[y==0].mean():.4f} / {s[y==1].mean():.4f}")
    print(f"  median normal/attack: {np.median(s[y==0]):.4f} / {np.median(s[y==1]):.4f}")
    print(f"  share of rows with score >= 0.99: normal {np.mean(s[y==0]>=0.99):.1%}, attack {np.mean(s[y==1]>=0.99):.1%}")
