"""
apexis.brain.models.ensemble
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
Ensemble scorer — weighted combination of IF + AE scores.

Why ensemble?
─────────────
IF  → great for point anomalies (single weird request)
AE  → great for behavioral pattern anomalies (sequential attack campaigns)

Together they cover all 6 attack types better than either alone.

Final score = w_if × IF_score + w_ae × AE_score
The weights come from 4-fold expanding-window blocked temporal
cross-validation on the train+val pool only (brain/train.py). After the
Dec 2026 generator fixes (label leaks removed, per-user IP pools) and the
identity-flag scaling in the Autoencoder and the per-IP timing features,
the search selected w_if=0.30, w_ae=0.70 (mean CV F1 = 0.915). The earlier
0.10/0.90 weights were selected on the old, leaky data and no longer apply. The constructor
defaults below match the current weights; re-run brain/train.py if the
data or features change.
"""

import json
import numpy as np
import pandas as pd
import pickle
from pathlib import Path
from sklearn.metrics import (
    roc_auc_score, average_precision_score,
    classification_report, precision_recall_curve,
)
from brain.models.isolation_forest import ApexisIsolationForest
from brain.models.autoencoder import ApexisAutoencoder


class ApexisEnsemble:

    def __init__(self, w_if=0.30, w_ae=0.70):
        assert abs(w_if + w_ae - 1.0) < 1e-6
        self.w_if      = w_if
        self.w_ae      = w_ae
        self.if_model  = None
        self.ae_model  = None
        self.is_trained = False

    def fit(self, df: pd.DataFrame):
        print("\n[ensemble] ── Isolation Forest ──")
        self.if_model = ApexisIsolationForest()
        self.if_model.fit(df)

        print("\n[ensemble] ── Autoencoder ──")
        self.ae_model = ApexisAutoencoder()
        self.ae_model.fit(df)

        self.is_trained = True
        return self

    def score(self, df: pd.DataFrame) -> np.ndarray:
        return self.w_if * self.if_model.score(df) + self.w_ae * self.ae_model.score(df)

    @staticmethod
    def threat_level(score: float) -> str:
        if score >= 0.80: return "CRITICAL"
        if score >= 0.60: return "HIGH"
        if score >= 0.40: return "MEDIUM"
        if score >= 0.20: return "LOW"
        return "NORMAL"

    def evaluate(self, df: pd.DataFrame) -> dict:
        y       = df["is_attack"].values
        scores  = {
            "IsolationForest": self.if_model.score(df),
            "Autoencoder":     self.ae_model.score(df),
            "Ensemble":        self.score(df),
        }
        results = {}

        # First pass: compute metrics for every model before printing anything,
        # so the "best" label below can be based on the actual numbers instead
        # of being hardcoded to a fixed model name.
        for name, sc in scores.items():
            prec, rec, thr = precision_recall_curve(y, sc)
            f1   = 2 * prec * rec / (prec + rec + 1e-8)
            bi   = np.argmax(f1)
            best_thr = float(thr[bi]) if bi < len(thr) else 0.5
            ypred    = (sc >= best_thr).astype(int)
            roc      = roc_auc_score(y, sc)
            ap       = average_precision_score(y, sc)

            # Per attack type mean score
            atk_scores = {}
            if "attack_type" in df.columns:
                for at in df["attack_type"].unique():
                    if at == "": continue
                    m = df["attack_type"] == at
                    atk_scores[at] = round(float(sc[m].mean()), 4)

            results[name] = dict(
                roc_auc=round(roc,4), avg_precision=round(ap,4),
                best_f1=round(float(f1[bi]),4), best_threshold=round(best_thr,4),
                attack_type_scores=atk_scores,
                report=classification_report(y, ypred, target_names=["normal","attack"]),
            )

        # "Best" is whichever model actually has the highest F1 here, not a
        # fixed name. On some evaluation sets this will not be the ensemble
        # (e.g. a standalone detector can win on ROC-AUC specifically) --
        # that should be visible in the printout, not hidden by a label.
        best_name = max(results, key=lambda n: results[n]["best_f1"])

        print(f"\n{'═'*58}")
        print(f"  {'Model':<20} {'ROC-AUC':>9} {'AvgPrec':>9} {'F1':>9}")
        print(f"{'─'*58}")
        for name, sc in scores.items():
            r = results[name]
            marker = " ◀ BEST (F1)" if name == best_name else ""
            print(f"  {name:<20} {r['roc_auc']:>9.4f} {r['avg_precision']:>9.4f} {r['best_f1']:>9.4f}{marker}")
        print(f"{'═'*58}")

        # Per-attack-type detection (ensemble)
        atk = results["Ensemble"]["attack_type_scores"]
        if atk:
            print(f"\n  Ensemble mean score per attack type:")
            for at, sc in sorted(atk.items(), key=lambda x: -x[1]):
                bar = "█" * int(sc * 25)
                print(f"    {at:<28} {sc:.4f}  {bar}")

        # Full classification report for ensemble
        ens_sc = scores["Ensemble"]
        bt     = results["Ensemble"]["best_threshold"]
        print(f"\n  Full classification report (Ensemble, threshold={bt:.3f}):")
        print(results["Ensemble"]["report"])

        return results

    def save(self, dir_path: str):
        Path(dir_path).mkdir(parents=True, exist_ok=True)
        self.if_model.save(f"{dir_path}/isolation_forest.pkl")
        self.ae_model.save(f"{dir_path}/autoencoder.pkl")
        with open(f"{dir_path}/ensemble_meta.json", "w") as f:
            json.dump({"w_if": self.w_if, "w_ae": self.w_ae}, f, indent=2)
        print(f"\n  [ensemble] All models saved → {dir_path}/")

    @classmethod
    def load(cls, dir_path: str):
        with open(f"{dir_path}/ensemble_meta.json") as f:
            m = json.load(f)
        obj = cls(w_if=m["w_if"], w_ae=m["w_ae"])
        obj.if_model   = ApexisIsolationForest.load(f"{dir_path}/isolation_forest.pkl")
        obj.ae_model   = ApexisAutoencoder.load(f"{dir_path}/autoencoder.pkl")
        obj.is_trained = True
        return obj