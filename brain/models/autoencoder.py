"""
apexis.brain.models.autoencoder
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
Autoencoder anomaly detector — PyTorch.

How it works
────────────
Trained ONLY on normal (non-attack) records.
Learns to compress → reconstruct what normal API traffic looks like.

At inference:
  Normal  → low reconstruction error  (pattern was learned)
  Attack  → HIGH reconstruction error (never seen this pattern)

Architecture: Input → 64 → 32 → 16[bottleneck] → 32 → 64 → Input
Loss: MSE between input and reconstruction
Anomaly score: normalised per-sample reconstruction MSE

CALIBRATION NOTE: score() clips and normalizes using FIXED percentile
bounds (1st/99th) learned from the TRAINING reconstruction-error
distribution, not from whatever batch is currently being scored. This
makes scores comparable across different evaluation datasets, rather
than being re-scaled differently every time depending on what else is
in the batch.
"""

import numpy as np
import pandas as pd
import pickle
import torch
import torch.nn as nn
from pathlib import Path
from torch.utils.data import DataLoader, TensorDataset
from sklearn.preprocessing import RobustScaler
from sklearn.metrics import (
    roc_auc_score, average_precision_score,
    classification_report, precision_recall_curve,
)


def _feat_cols(df: pd.DataFrame) -> list:
    exclude = {"is_attack", "attack_type", "request_id", "ts"}
    return [c for c in df.columns
            if c not in exclude and pd.api.types.is_numeric_dtype(df[c])]


class _Net(nn.Module):
    def __init__(self, d: int):
        super().__init__()
        self.encoder = nn.Sequential(
            nn.Linear(d, 64), nn.BatchNorm1d(64), nn.ReLU(), nn.Dropout(0.1),
            nn.Linear(64, 32), nn.BatchNorm1d(32), nn.ReLU(),
            nn.Linear(32, 16),
        )
        self.decoder = nn.Sequential(
            nn.Linear(16, 32), nn.BatchNorm1d(32), nn.ReLU(), nn.Dropout(0.1),
            nn.Linear(32, 64), nn.BatchNorm1d(64), nn.ReLU(),
            nn.Linear(64, d),
        )

    def forward(self, x):
        return self.decoder(self.encoder(x))


class ApexisAutoencoder:

    def __init__(self, epochs=30, batch_size=2048, lr=1e-3, random_state=42):
        self.epochs       = epochs
        self.batch_size   = batch_size
        self.lr           = lr
        self.device       = torch.device("cuda" if torch.cuda.is_available() else "cpu")
        self.scaler       = RobustScaler()
        self.net          = None
        self.feature_cols = None
        self.train_losses = []
        self.is_trained   = False
        self._err_p1      = None
        self._err_p99     = None
        torch.manual_seed(random_state)

    def fit(self, df: pd.DataFrame):
        self.feature_cols = _feat_cols(df)

        # CRITICAL: train only on normal records
        train = df[df["is_attack"] == 0] if "is_attack" in df.columns else df
        print(f"  [AE] Training on {len(train):,} normal records only")
        print(f"  [AE] Architecture: {len(self.feature_cols)}→64→32→16→32→64→{len(self.feature_cols)}")
        print(f"  [AE] Device: {self.device}  Epochs: {self.epochs}")

        X     = self.scaler.fit_transform(train[self.feature_cols].values.astype(np.float32))
        ds    = TensorDataset(torch.tensor(X))
        dl    = DataLoader(ds, batch_size=self.batch_size, shuffle=True, num_workers=0)
        self.net = _Net(X.shape[1]).to(self.device)

        opt   = torch.optim.Adam(self.net.parameters(), lr=self.lr, weight_decay=1e-5)
        sched = torch.optim.lr_scheduler.ReduceLROnPlateau(opt, patience=3, factor=0.5)
        crit  = nn.MSELoss()

        self.net.train()
        for ep in range(1, self.epochs + 1):
            total = 0.0
            for (b,) in dl:
                b    = b.to(self.device)
                opt.zero_grad()
                loss = crit(self.net(b), b)
                loss.backward()
                nn.utils.clip_grad_norm_(self.net.parameters(), 1.0)
                opt.step()
                total += loss.item() * len(b)
            avg = total / len(train)
            self.train_losses.append(avg)
            sched.step(avg)
            if ep % 5 == 0 or ep == 1:
                print(f"    Epoch {ep:>3}/{self.epochs}  loss={avg:.6f}")

        self.is_trained = True

        # Fix normalization bounds using the TRAINING reconstruction-error
        # distribution, so score() produces comparable values across any
        # future dataset, not just whatever batch happens to be scored.
        train_errors = self._errors(train)
        self._err_p1  = float(np.percentile(train_errors, 1))
        self._err_p99 = float(np.percentile(train_errors, 99))

        print("  [AE] Done ✓")
        return self

    def _errors(self, df: pd.DataFrame) -> np.ndarray:
        X  = self.scaler.transform(df[self.feature_cols].values.astype(np.float32))
        self.net.eval()
        errs = []
        with torch.no_grad():
            for i in range(0, len(X), 4096):
                b    = torch.tensor(X[i:i+4096]).to(self.device)
                recon = self.net(b)
                mse  = ((recon - b) ** 2).mean(dim=1).cpu().numpy()
                errs.extend(mse)
        return np.array(errs)

    def score(self, df: pd.DataFrame) -> np.ndarray:
        """Return anomaly score [0,1]. 1 = most anomalous.
        Uses FIXED percentile bounds learned at training time, not the
        current batch, so scores are comparable across different
        evaluation sets."""
        if self._err_p1 is None or self._err_p99 is None:
            raise RuntimeError(
                "Model was loaded from an older save file without calibration "
                "bounds. Re-run recalibrate.py to fix this model."
            )
        e       = self._errors(df)
        p1, p99 = self._err_p1, self._err_p99
        clipped = np.clip(e, p1, p99)
        return (clipped - p1) / (p99 - p1 + 1e-9)

    def evaluate(self, df: pd.DataFrame) -> dict:
        scores = self.score(df)
        y      = df["is_attack"].values
        prec, rec, thr = precision_recall_curve(y, scores)
        f1     = 2 * prec * rec / (prec + rec + 1e-8)
        bi     = np.argmax(f1)
        thresh = float(thr[bi]) if bi < len(thr) else 0.5
        ypred  = (scores >= thresh).astype(int)

        metrics = dict(
            model          = "Autoencoder",
            roc_auc        = round(roc_auc_score(y, scores), 4),
            avg_precision  = round(average_precision_score(y, scores), 4),
            best_f1        = round(float(f1[bi]), 4),
            best_threshold = round(thresh, 4),
            report         = classification_report(y, ypred, target_names=["normal","attack"]),
        )
        print(f"\n── Autoencoder ───────────────────────────────────")
        print(f"  ROC-AUC        : {metrics['roc_auc']}")
        print(f"  Avg Precision  : {metrics['avg_precision']}")
        print(f"  Best F1        : {metrics['best_f1']}  (threshold={thresh:.3f})")
        print(metrics["report"])
        return metrics

    def save(self, path: str):
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        with open(path, "wb") as f:
            pickle.dump({
                "scaler": self.scaler, "net_state": self.net.state_dict(),
                "input_dim": len(self.feature_cols), "feature_cols": self.feature_cols,
                "train_losses": self.train_losses,
                "cfg": {"epochs": self.epochs, "batch_size": self.batch_size, "lr": self.lr},
                "err_p1": self._err_p1, "err_p99": self._err_p99,
            }, f)
        print(f"  [AE] Saved → {path}")

    @classmethod
    def load(cls, path: str):
        with open(path, "rb") as f:
            s = pickle.load(f)
        obj = cls(**s["cfg"])
        obj.scaler, obj.feature_cols, obj.train_losses = s["scaler"], s["feature_cols"], s["train_losses"]
        obj.net = _Net(s["input_dim"]).to(obj.device)
        obj.net.load_state_dict(s["net_state"])
        obj.net.eval()
        obj._err_p1  = s.get("err_p1")
        obj._err_p99 = s.get("err_p99")
        obj.is_trained = True
        return obj