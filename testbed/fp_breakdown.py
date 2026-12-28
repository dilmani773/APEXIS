"""
False-positive breakdown for the Round 4 real testbed runs (for the paper).

For every run: how many NORMAL rows the frozen ensemble flags at the fixed
synthetic threshold (read from the models folder), split by client type (human vs good bot), and a
likely reason for each flagged human row. Each flagged row gets the FIRST
reason that applies, in this order:
  1. identity   : IP new for the user, IP not the usual one, or country not
                  the usual one
  2. user_401   : the user had failed logins (401) in the last 5 minutes,
                  e.g. a credential-stuffing campaign was guessing that account
  3. first_req  : first request of a session (login)
  4. other

Run from your project root (PowerShell):
    python testbed\\fp_breakdown.py testbed\\testbed_logs_run1_labeled.csv testbed\\testbed_logs_run2_labeled.csv testbed\\testbed_logs_run3_labeled.csv

Writes testbed\\fp_breakdown.json and prints a table.
"""
import argparse
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd

sys.path.insert(0, str(Path(__file__).parent.parent))
from brain.models.ensemble import ApexisEnsemble          # noqa: E402
from brain.features.extractor import build_feature_matrix  # noqa: E402

THR = None   # read from the models folder in main()
REASONS = ["identity", "user_401", "first_req", "other"]


def ensemble_threshold(models_dir):
    """Best-F1 ensemble threshold on the SYNTHETIC test split, as saved by
    brain/train.py next to the models. Never chosen on real data."""
    p = Path(models_dir) / "eval_results_test_split.json"
    return float(json.loads(p.read_text())["ensemble_results"]["Ensemble"]["best_threshold"])


def reason(row):
    if row["is_new_ip_for_user"] or row["is_home_ip_deviation"] or row["is_foreign_country_for_user"]:
        return "identity"
    if row["us_300s_401_rate"] > 0:
        return "user_401"
    if row["requests_in_session"] <= 1:
        return "first_req"
    return "other"


def one_run(path, ens):
    raw = pd.read_csv(path)
    F = build_feature_matrix(raw, include_labels=True)
    F = F.merge(raw[["request_id", "session_id"]], on="request_id", how="left", suffixes=("", "_raw"))
    F["score"] = ens.w_if * ens.if_model.score(F) + ens.w_ae * ens.ae_model.score(F)
    F["flag"] = F["score"] >= THR
    N = F[F["is_attack"] == 0].copy()
    N["client"] = np.where(N["session_id"].astype(str).str.startswith("sess_goodbot_"), "good_bot", "human")
    out = {"run": Path(path).name, "normal_rows": int(len(N)), "flagged": int(N["flag"].sum()),
           "fpr": float(N["flag"].mean())}
    for c in ("human", "good_bot"):
        g = N[N["client"] == c]
        out[f"{c}_rows"] = int(len(g))
        out[f"{c}_flagged"] = int(g["flag"].sum())
        out[f"{c}_fpr"] = float(g["flag"].mean()) if len(g) else 0.0
    fl = N[N["flag"] & (N["client"] == "human")]
    r = fl.apply(reason, axis=1) if len(fl) else pd.Series(dtype=str)
    for k in REASONS:
        out[f"reason_{k}"] = int((r == k).sum())
    # how many flagged human rows have each signal at all (not exclusive)
    out["has_identity"] = int((fl[["is_new_ip_for_user", "is_home_ip_deviation",
                                   "is_foreign_country_for_user"]].sum(axis=1) > 0).sum())
    out["has_user_401"] = int((fl["us_300s_401_rate"] > 0).sum())
    out["has_first_req"] = int((fl["requests_in_session"] <= 1).sum())
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("runs", nargs="+")
    ap.add_argument("--models", default="brain/saved_models_frozen")
    ap.add_argument("--out", default="testbed/fp_breakdown.json")
    a = ap.parse_args()
    global THR
    ens = ApexisEnsemble.load(a.models)
    THR = ensemble_threshold(a.models)
    res = [one_run(p, ens) for p in a.runs]

    keys = ["normal_rows", "flagged", "fpr", "human_rows", "human_flagged", "human_fpr",
            "good_bot_rows", "good_bot_flagged", "good_bot_fpr"] + [f"reason_{k}" for k in REASONS] + \
           ["has_identity", "has_user_401", "has_first_req"]
    print(f"\n[fp_breakdown] threshold {THR}\n")
    print(f"  {'':<20}" + "".join(f"{r['run'][:22]:>24}" for r in res))
    for k in keys:
        vals = [r[k] for r in res]
        fmt = (lambda v: f"{v:>24.4f}") if isinstance(vals[0], float) else (lambda v: f"{v:>24,}")
        print(f"  {k:<20}" + "".join(fmt(v) for v in vals))
    tot_h = sum(r["human_flagged"] for r in res)
    print(f"\n  All runs: flagged human rows = {tot_h}")
    for k in REASONS:
        n = sum(r[f'reason_{k}'] for r in res)
        print(f"    {k:<10} {n:>5}  ({n / max(tot_h, 1):.1%})")
    Path(a.out).write_text(json.dumps(res, indent=2))
    print(f"\n  Saved {a.out}\n[fp_breakdown] Done.")


if __name__ == "__main__":
    main()
