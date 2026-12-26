"""
Round 4: evaluate a FROZEN model on several real testbed runs.

  - The model is loaded from a frozen copy (brain/saved_models_frozen by
    default) and is never retrained. File hashes are printed so you can
    show the same model was used for every run.
  - Every model's decision threshold is FIXED in advance: the best-F1
    threshold on the SYNTHETIC test split. The real data is never used to
    pick a threshold. (Earlier scripts chose the best threshold on the real
    data itself, which is optimistic.) The "oracle" best-F1 on each run is
    printed only for reference.
  - Reports each run, then mean +- std across runs, per-attack recall, and
    campaign-level detection.

Run from your project root:
    python testbed\\evaluate_runs.py testbed\\testbed_logs_run1_labeled.csv testbed\\testbed_logs_run2_labeled.csv testbed\\testbed_logs_run3_labeled.csv
"""
import argparse
import hashlib
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import roc_auc_score, average_precision_score, precision_recall_curve

sys.path.insert(0, str(Path(__file__).parent.parent))

from brain.models.ensemble import ApexisEnsemble
from brain.features.extractor import build_feature_matrix

FEATURES_PATH = "data/processed/feature_matrix.parquet"
TEST_FRAC = 0.20


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()[:12]


def at_threshold(y, s, thr):
    pred = s >= thr
    tp = int((pred & (y == 1)).sum()); fp = int((pred & (y == 0)).sum())
    fn = int((~pred & (y == 1)).sum())
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
    fpr = fp / max(int((y == 0).sum()), 1)
    return dict(precision=prec, recall=rec, f1=f1, fpr=fpr)


def oracle_f1(y, s):
    p, r, _ = precision_recall_curve(y, s)
    return float(np.max(2 * p * r / (p + r + 1e-8)))


def campaigns(df, flag):
    rows = []
    d = df.assign(flag=flag)
    for (atype, cid), g in d[d["is_attack"] == 1].groupby(["attack_type", "campaign_id"]):
        g = g.sort_values("ts")
        hit = np.flatnonzero(g["flag"].values)
        rows.append(dict(attack_type=atype, campaign_id=cid, length=len(g),
                         detected=bool(len(hit)),
                         req_to_detect=(hit[0] + 1) if len(hit) else np.nan,
                         sec_to_detect=((g["ts"].iloc[hit[0]] - g["ts"].iloc[0]).total_seconds()
                                        if len(hit) else np.nan)))
    return pd.DataFrame(rows)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("runs", nargs="+", help="labeled run CSVs (from label_run.py)")
    ap.add_argument("--models", default="brain/saved_models_frozen")
    ap.add_argument("--out", default="testbed/round4_results.json")
    a = ap.parse_args()

    mdir = Path(a.models)
    print(f"[round4] Frozen model: {mdir}")
    for f in sorted(mdir.glob("*.pkl")) + sorted(mdir.glob("ensemble_meta.json")):
        print(f"  {f.name:<24} sha256={sha(f)}")
    ens = ApexisEnsemble.load(str(mdir))
    print(f"  weights: w_if={ens.w_if}  w_ae={ens.w_ae}")

    # ── Fixed thresholds from the synthetic test split ───────────────────────
    syn = pd.read_parquet(FEATURES_PATH).sort_values("ts").reset_index(drop=True)
    syn_test = syn.iloc[int(len(syn) * (1 - TEST_FRAC)):].reset_index(drop=True)
    syn_res = ens.evaluate(syn_test)
    thr = {"IsolationForest": syn_res["IsolationForest"]["best_threshold"],
           "Autoencoder": syn_res["Autoencoder"]["best_threshold"],
           "Ensemble": syn_res["Ensemble"]["best_threshold"]}
    print("\n[round4] Thresholds FIXED from synthetic test split: "
          + ", ".join(f"{k}={v:.3f}" for k, v in thr.items()))

    per_run, per_type, camp_all = [], [], []
    for k, path in enumerate(a.runs, 1):
        raw = pd.read_csv(path)
        feats = build_feature_matrix(raw, include_labels=True)
        feats = feats.merge(raw[["request_id", "campaign_id"]], on="request_id", how="left")
        y = feats["is_attack"].values
        scores = {"IsolationForest": ens.if_model.score(feats),
                  "Autoencoder": ens.ae_model.score(feats)}
        scores["Ensemble"] = ens.w_if * scores["IsolationForest"] + ens.w_ae * scores["Autoencoder"]

        print(f"\n{'=' * 78}\n  RUN {k}: {path}   rows={len(feats):,}  attacks={int(y.sum()):,}\n{'=' * 78}")
        print(f"  {'model':<16} {'ROC-AUC':>8} {'AvgPrec':>8} {'F1@fixed':>9} {'Prec':>7} "
              f"{'Recall':>7} {'FPR':>7} {'F1 oracle':>10}")
        for m, s in scores.items():
            r = dict(run=k, model=m, roc_auc=roc_auc_score(y, s), avg_prec=average_precision_score(y, s),
                     **at_threshold(y, s, thr[m]), f1_oracle=oracle_f1(y, s))
            per_run.append(r)
            print(f"  {m:<16} {r['roc_auc']:>8.4f} {r['avg_prec']:>8.4f} {r['f1']:>9.4f} "
                  f"{r['precision']:>7.4f} {r['recall']:>7.4f} {r['fpr']:>7.4f} {r['f1_oracle']:>10.4f}")

        flag = scores["Ensemble"] >= thr["Ensemble"]
        print(f"\n  Ensemble per attack type (fixed threshold {thr['Ensemble']:.3f}):")
        for at in sorted(feats.loc[y == 1, "attack_type"].unique()):
            m_ = (feats["attack_type"] == at).values & (y == 1)
            per_type.append(dict(run=k, attack_type=at, rows=int(m_.sum()), recall=float(flag[m_].mean())))
            print(f"    {at:<22} rows={int(m_.sum()):>5}  recall={flag[m_].mean():.4f}")
        c = campaigns(feats, flag).assign(run=k)
        camp_all.append(c)

    # ── Across runs ──────────────────────────────────────────────────────────
    R = pd.DataFrame(per_run); T = pd.DataFrame(per_type); C = pd.concat(camp_all)
    n = len(a.runs)
    print(f"\n{'#' * 78}\n  SUMMARY over {n} runs (mean +- std), frozen model, fixed thresholds\n{'#' * 78}")
    print(f"  {'model':<16} {'ROC-AUC':>15} {'AvgPrec':>15} {'F1@fixed':>15} {'FPR':>15}")
    for m in ["IsolationForest", "Autoencoder", "Ensemble"]:
        g = R[R["model"] == m]
        cell = lambda c: f"{g[c].mean():.4f}+-{g[c].std(ddof=1) if n > 1 else 0:.4f}"
        print(f"  {m:<16} {cell('roc_auc'):>15} {cell('avg_prec'):>15} {cell('f1'):>15} {cell('fpr'):>15}")

    print(f"\n  Ensemble recall per attack type:")
    for at, g in T.groupby("attack_type"):
        sd = g["recall"].std(ddof=1) if len(g) > 1 else 0
        print(f"    {at:<22} {g['recall'].mean():.4f} +- {sd:.4f}   (rows per run: {int(g['rows'].mean())})")

    print(f"\n  Campaign-level (all runs together):")
    print(f"    {'attack_type':<22} {'campaigns':>9} {'detected':>9} {'med_req':>8} {'max_req':>8} {'med_sec':>8}")
    for at, g in C.groupby("attack_type"):
        d = g[g["detected"]]
        print(f"    {at:<22} {len(g):>9} {int(g['detected'].sum()):>9} {d['req_to_detect'].median():>8.0f} "
              f"{d['req_to_detect'].max():>8.0f} {d['sec_to_detect'].median():>8.1f}")

    out = dict(thresholds=thr, weights=dict(w_if=ens.w_if, w_ae=ens.w_ae),
               model_hashes={f.name: sha(f) for f in mdir.glob("*.pkl")},
               runs=a.runs, per_run=R.to_dict("records"), per_type=T.to_dict("records"),
               campaigns=C.astype(object).where(C.notna(), None).to_dict("records"))
    Path(a.out).write_text(json.dumps(out, indent=2, default=str))
    print(f"\n[round4] Saved -> {a.out}")


if __name__ == "__main__":
    main()
