"""
apexis.brain.models.isolation_forest
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
Isolation Forest anomaly detector.

How it works
────────────
Builds 200 random decision trees. Each tree randomly selects a feature
and a split value. Anomalies (attacks) are isolated in fewer splits
because they sit in sparse, unusual regions of feature space.

anomaly_score = avg path length across all trees
  short path  → isolated quickly → ANOMALY
  long path   → hard to isolate  → NORMAL

Key advantage: purely UNSUPERVISED — no labels needed at training time.
This is realistic for production where you don't know attack patterns ahead.

CALIBRATION NOTE: score() uses FIXED normalization bounds learned during
fit(), not the min/max of whatever batch is currently being scored. This
makes scores comparable across different evaluation datasets (e.g. a
synthetic test set vs. real-world traffic), rather than being re-scaled
differently every time depending on what else is in the batch.
"""

import numpy as np
import pandas as pd
import pickle
from pathlib import Path
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import RobustScaler
from sklearn.metrics import (
    roc_auc_score, average_precision_score,
    classification_report, precision_recall_curve,
)


def _feat_cols(df: pd.DataFrame) -> list:
    exclude = {"is_attack", "attack_type", "request_id", "ts"}
    return [c for c in df.columns
            if c not in exclude and pd.api.types.is_numeric_dtype(df[c])]


class ApexisIsolationForest:

    def __init__(self, n_estimators=200, contamination=0.08, random_state=42, n_jobs=-1):
        self.scaler    = RobustScaler()
        self.model     = IsolationForest(
            n_estimators=n_estimators,
            contamination=contamination,
            random_state=random_state,
            n_jobs=n_jobs,
        )
        self.feature_cols = None
        self.is_trained   = False
        self._score_lo    = None
        self._score_hi    = None

    def fit(self, df: pd.DataFrame):
        self.feature_cols = _feat_cols(df)
        X = df[self.feature_cols].values.astype(np.float32)
        print(f"  [IF] Fitting on {X.shape[0]:,} samples × {X.shape[1]} features")
        X_sc = self.scaler.fit_transform(X)
        self.model.fit(X_sc)
        self.is_trained = True

        # Fix normalization bounds using the TRAINING distribution, so
        # score() produces comparable values across any future dataset,
        # not just whatever batch happens to be passed in at inference time.
        raw = self.model.decision_function(X_sc)
        flipped = -raw
        self._score_lo = float(flipped.min())
        self._score_hi = float(flipped.max())

        print("  [IF] Done ✓")
        return self

    def score(self, df: pd.DataFrame) -> np.ndarray:
        """Return anomaly probability [0,1]. 1 = most anomalous.
        Uses FIXED bounds learned at training time, not the current
        batch, so scores are comparable across different evaluation sets."""
        if self._score_lo is None or self._score_hi is None:
            raise RuntimeError(
                "Model was loaded from an older save file without calibration "
                "bounds. Re-run recalibrate.py to fix this model."
            )
        X    = df[self.feature_cols].values.astype(np.float32)
        X_sc = self.scaler.transform(X)
        raw  = self.model.decision_function(X_sc)   # lower = more anomalous
        flipped = -raw
        lo, hi = self._score_lo, self._score_hi
        return np.clip((flipped - lo) / (hi - lo + 1e-9), 0.0, 1.0)

    def evaluate(self, df: pd.DataFrame) -> dict:
        scores = self.score(df)
        y      = df["is_attack"].values
        prec, rec, thr = precision_recall_curve(y, scores)
        f1     = 2 * prec * rec / (prec + rec + 1e-8)
        bi     = np.argmax(f1)
        thresh = float(thr[bi]) if bi < len(thr) else 0.5
        ypred  = (scores >= thresh).astype(int)

        metrics = dict(
            model          = "IsolationForest",
            roc_auc        = round(roc_auc_score(y, scores), 4),
            avg_precision  = round(average_precision_score(y, scores), 4),
            best_f1        = round(float(f1[bi]), 4),
            best_threshold = round(thresh, 4),
            report         = classification_report(y, ypred, target_names=["normal","attack"]),
        )
        print(f"\n── Isolation Forest ──────────────────────────────")
        print(f"  ROC-AUC        : {metrics['roc_auc']}")
        print(f"  Avg Precision  : {metrics['avg_precision']}")
        print(f"  Best F1        : {metrics['best_f1']}  (threshold={thresh:.3f})")
        print(metrics["report"])
        return metrics

    def save(self, path: str):
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        with open(path, "wb") as f:
            pickle.dump({
                "scaler": self.scaler, "model": self.model,
                "feature_cols": self.feature_cols,
                "score_lo": self._score_lo, "score_hi": self._score_hi,
            }, f)
        print(f"  [IF] Saved → {path}")

    @classmethod
    def load(cls, path: str):
        with open(path, "rb") as f:
            s = pickle.load(f)
        obj = cls()
        obj.scaler, obj.model, obj.feature_cols = s["scaler"], s["model"], s["feature_cols"]
        obj._score_lo = s.get("score_lo")
        obj._score_hi = s.get("score_hi")
        obj.is_trained = True
        return obj