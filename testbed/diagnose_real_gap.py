"""
Find out WHY the synthetic-trained models fail on the real testbed.
Copy to testbed/ and run from the project root:
    python testbed/diagnose_real_gap.py

It runs 4 checks:
 1. Score distributions, normal vs attack (is the direction inverted?)
 2. IP concentration in the real logs (did all normal traffic come from one IP?)
 3. Which features differ most between real normal rows and synthetic normal rows
 4. Counterfactual: give each normal session its own IP, re-score, compare AUC
"""
import sys, hashlib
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

def score_all(df):
    f = build_feature_matrix(df, include_labels=True)
    y = f["is_attack"].values
    s = {"IsolationForest": np.asarray(ens.if_model.score(f)),
         "Autoencoder":     np.asarray(ens.ae_model.score(f)),
         "Ensemble":        np.asarray(ens.score(f))}
    return f, y, s

print("=" * 64, "\n1. SCORES, NORMAL vs ATTACK (real testbed)\n", "=" * 64, sep="")
feats, y, scores = score_all(raw)
print(f"rows={len(y):,}  attacks={int(y.sum())}")
for name, s in scores.items():
    print(f"\n{name}: ROC-AUC {roc_auc_score(y, s):.4f}")
    print(f"  mean   normal/attack : {s[y==0].mean():.4f} / {s[y==1].mean():.4f}")
    print(f"  median normal/attack : {np.median(s[y==0]):.4f} / {np.median(s[y==1]):.4f}")
    print(f"  share >= 0.99        : normal {np.mean(s[y==0]>=0.99):.1%}, attack {np.mean(s[y==1]>=0.99):.1%}")

print("\n", "=" * 64, "\n2. IP CONCENTRATION (real logs)\n", "=" * 64, sep="")
g = raw.groupby("ip_address").agg(rows=("is_attack", "size"), attacks=("is_attack", "sum"))
print(g.sort_values("rows", ascending=False).head(8))
n = raw[raw.is_attack == 0]
print(f"\nnormal rows: {len(n):,} from {n.ip_address.nunique()} distinct IPs; "
      f"top IP holds {n.ip_address.value_counts().iloc[0] / len(n):.1%}")

print("\n", "=" * 64, "\n3a. FEATURES: real normal vs real attack (no parquet needed)\n", "=" * 64, sep="")
num = [c for c in feats.columns if pd.api.types.is_numeric_dtype(feats[c]) and c not in {"is_attack", "request_id", "ts"}]
rn_, ra_ = feats[feats["is_attack"] == 0], feats[feats["is_attack"] == 1]
rows = []
for c in num:
    sd = feats[c].std() or 1.0
    rows.append((c, rn_[c].median(), ra_[c].median(), (ra_[c].mean() - rn_[c].mean()) / sd))
t = pd.DataFrame(rows, columns=["feature", "normal_median", "attack_median", "attack_minus_normal_in_SD"])
t = t.reindex(t.attack_minus_normal_in_SD.abs().sort_values(ascending=False).index)
print(t.head(15).to_string(index=False))
print("\nLook at the ip_*_req_count rows: if normal_median is much larger than attack_median,")
print("normal traffic looks like a flood and attacks look quiet to the IP features.")

print("\n", "=" * 64, "\n3b. FEATURE SHIFT: real normal vs synthetic normal\n", "=" * 64, sep="")
syn_path = ROOT / "data/processed/feature_matrix.parquet"
try:
    syn = pd.read_parquet(syn_path)
    syn = syn[syn["is_attack"] == 0]
    cols = [c for c in num if c in syn.columns]
    out = []
    for c in cols:
        q1, q3 = syn[c].quantile([.25, .75])
        iqr = (q3 - q1) or syn[c].std() or 1.0
        out.append((c, syn[c].median(), rn_[c].median(), (rn_[c].median() - syn[c].median()) / iqr))
    t2 = pd.DataFrame(out, columns=["feature", "synthetic_median", "real_median", "shift_in_IQR"])
    t2 = t2.reindex(t2.shift_in_IQR.abs().sort_values(ascending=False).index)
    print(t2.head(15).to_string(index=False))
except Exception as e:
    print("Skipped (parquet could not be read):", type(e).__name__)

print("\n", "=" * 64, "\n4. COUNTERFACTUAL: one IP per normal session\n", "=" * 64, sep="")
alt = raw.copy()
def fake_ip(sid):
    h = int(hashlib.md5(str(sid).encode()).hexdigest()[:8], 16)
    return f"10.{(h >> 16) & 255}.{(h >> 8) & 255}.{h & 255}"
m = alt.is_attack == 0
alt.loc[m, "ip_address"] = alt.loc[m, "session_id"].map(fake_ip)
_, y2, s2 = score_all(alt)
for name in s2:
    print(f"{name:16s} ROC-AUC  original {roc_auc_score(y, scores[name]):.4f}  ->  per-session IPs {roc_auc_score(y2, s2[name]):.4f}")
print("\nIf the AUC rises a lot here, the test setup (all normal traffic from one IP) is a main cause.")
