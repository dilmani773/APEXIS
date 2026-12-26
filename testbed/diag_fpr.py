"""
Diagnostic: which NORMAL rows of a real testbed run get flagged, and why?

Splits normal rows into groups (human vs good bot, endpoint, new session
login, non-US account, new IP) and shows the false positive rate of each at
the fixed synthetic threshold, then the features that add the most
Autoencoder error on flagged normal rows compared with synthetic normal rows.

Run from your project root:
    python testbed\\diag_fpr.py testbed\\testbed_logs_run1_labeled.csv
"""
import sys
from pathlib import Path
import numpy as np
import pandas as pd
import torch

sys.path.insert(0, str(Path(__file__).parent.parent))

from brain.models.ensemble import ApexisEnsemble
from brain.features.extractor import build_feature_matrix

RUN = sys.argv[1] if len(sys.argv) > 1 else "testbed/testbed_logs_run1_labeled.csv"
MODELS = sys.argv[2] if len(sys.argv) > 2 else "brain/saved_models_frozen"
THR = 0.791   # Ensemble threshold fixed from the synthetic test split

ens = ApexisEnsemble.load(MODELS)
raw = pd.read_csv(RUN)
F = build_feature_matrix(raw, include_labels=True)
F = F.merge(raw[["request_id", "session_id", "user_agent", "country_code", "endpoint"]],
            on="request_id", how="left", suffixes=("", "_raw"))
s_if = ens.if_model.score(F); s_ae = ens.ae_model.score(F)
F["score"] = ens.w_if * s_if + ens.w_ae * s_ae
F["s_if"], F["s_ae"] = s_if, s_ae
F["flag"] = F["score"] >= THR
N = F[F["is_attack"] == 0].copy()
N["group"] = np.where(N["session_id"].astype(str).str.startswith("sess_goodbot_"), "good_bot", "human")

def show(title, key):
    print(f"\n  FPR by {title}:")
    g = N.groupby(key)["flag"].agg(["count", "mean"]).sort_values("count", ascending=False)
    print(g.head(12).rename(columns={"mean": "fpr"}).to_string())

print(f"\n[diag_fpr] {RUN}: normal rows={len(N):,}  overall FPR={N['flag'].mean():.4f}")

# ── Environment checks: did the run happen the way it should? ──
ts = pd.to_datetime(raw["timestamp"], format="ISO8601")
mins = (ts.max() - ts.min()).total_seconds() / 60
print(f"\n  Environment checks:")
print(f"    time range           : {ts.min()} -> {ts.max()}  ({mins:.1f} min)")
print(f"    rows per minute      : {len(raw) / max(mins, 1e-9):.0f}  (expected ~600 for -u 150)")
print(f"    duplicate request_id : {int(raw['request_id'].duplicated().sum())}")
print(f"    header rows inside   : {int((raw['request_id'] == 'request_id').sum())}")
lat = raw.loc[raw['status_code'] == 200, 'latency_ms']
print(f"    latency_ms (200s)    : median={lat.median():.1f}  p90={lat.quantile(0.9):.1f}  "
      f"(simulated latency on: median ~100)")
print(f"    normal sessions      : {N['session_id'].nunique():,}   distinct normal IPs: "
      f"{raw.loc[raw['is_attack'] == 0, 'ip_address'].nunique():,}")
here = Path(__file__).parent
for f, size in [("testbed_api.py", 8346), ("locustfile_v3.py", 5282), ("attack_runner.py", 10762),
                ("label_run.py", 1272), ("evaluate_runs.py", 7614)]:
    p_ = here / f
    print(f"    {f:<20} size={p_.stat().st_size if p_.exists() else 'MISSING'} (expected {size})")
ext = here.parent / "brain" / "features" / "extractor.py"
print(f"    extractor.py         size={ext.stat().st_size} (expected 16278)")
show("client type", "group")
show("endpoint", "endpoint")
show("requests_in_session (first 6)", N["requests_in_session"].clip(upper=6))
show("country", "country_code")
show("is_new_ip_for_user", "is_new_ip_for_user")
print("\n  Mean IF / AE score, normal humans vs good bots vs attacks:")
print(F.assign(g=np.where(F["is_attack"] == 1, "attack", np.where(
    F["session_id"].astype(str).str.startswith("sess_goodbot_"), "good_bot", "human")))
      .groupby("g")[["s_if", "s_ae", "score"]].mean().round(3).to_string())

# Per-feature AE error: flagged normal rows vs synthetic normal
ae = ens.ae_model; cols = ae.feature_cols
def per_feat(df):
    X = ae.scaler.transform(df[cols].values.astype(np.float32))
    ae.net.eval(); out = np.zeros(len(cols))
    with torch.no_grad():
        for i in range(0, len(X), 4096):
            b = torch.tensor(X[i:i + 4096]).to(ae.device)
            out += ((ae.net(b) - b) ** 2).sum(dim=0).cpu().numpy()
    return out / max(len(X), 1)
syn = pd.read_parquet("data/processed/feature_matrix.parquet")
syn_n = syn[syn["is_attack"] == 0].sample(30000, random_state=0)
e_syn, e_fl = per_feat(syn_n), per_feat(N[N["flag"]]) if N["flag"].any() else None
if e_fl is not None:
    print("\n  Top 12 features by AE error on FLAGGED normal rows (vs synthetic normal):")
    print(f"  {'feature':<26} {'syn_norm':>9} {'flagged':>9} {'syn_mean':>10} {'real_mean':>10}")
    for i in np.argsort(-e_fl)[:12]:
        c = cols[i]
        print(f"  {c:<26} {e_syn[i]:>9.3f} {e_fl[i]:>9.3f} {syn_n[c].mean():>10.3f} {N.loc[N['flag'], c].mean():>10.3f}")
print("\n[diag_fpr] Done.")
