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

CALIBRATION NOTE (v2): score() maps the raw reconstruction error to
[0,1] with a SIGMOID on the log-scaled, z-normalised error, using the
mean/std of log1p(error) measured on the TRAINING reconstruction-error
distribution only. This replaces an earlier hard-clip calibration
(clip to the training p1/p99 bounds, then linearly rescale) which
caused almost every row of a dataset whose error distribution sits on
a different scale than training (e.g. real traffic vs. synthetic
training data) to get clipped to the same value and tied at 1.0 --
destroying the ranking the raw error still carries. A sigmoid never
hard-ties scores the way a clip does, so the ranking (and therefore
ROC-AUC) survives even when the real-world error scale differs from
the training scale. The calibration constants still come ONLY from
the training split, never from the data being scored.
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


class _HybridScaler:
    """
    RobustScaler for continuous features, rarity-aware z-score for binary
    (0/1) flags.

    Why: RobustScaler divides by the IQR. For a rare 0/1 flag (for example
    is_foreign_country_for_user, 1 in about 0.2% of normal rows) the IQR is
    0, so sklearn falls back to a scale of 1 and the flag stays at 1 after
    scaling, while count features reach 20-50. The flag then adds almost
    nothing to the reconstruction error, and the Autoencoder effectively
    cannot "hear" it. Scaling a flag by sqrt(p(1-p)), where p is its rate in
    normal training data, makes a rare flag loud and a common flag quiet,
    which is what we want for anomaly detection.

    std_floor caps how loud a very rare flag can get (z <= 1/std_floor), so
    one flag that never appears in training cannot explode the error.
    """

    # Only these flags get rarity scaling. They carry the identity-context
    # signal (who is using this account, from where). Rarity-scaling every
    # 0/1 flag was tested too: it helped on synthetic data but hurt on the
    # real testbed, so the change is kept narrow.
    IDENTITY_FLAGS = (
        "is_foreign_country_for_user", "is_home_ip_deviation",
        "is_new_ip_for_user", "is_unknown_geo",
    )

    def __init__(self, std_floor: float = 0.05, only=IDENTITY_FLAGS):
        self.std_floor = std_floor
        self.only = only            # None = every 0/1 column
        self.robust = RobustScaler()
        self.bin_idx = None
        self.cont_idx = None
        self.bin_mean = None
        self.bin_std = None

    def fit(self, X: np.ndarray, names=None):
        is_bin = np.all((X == 0) | (X == 1), axis=0)
        if self.only is not None:
            if names is None:
                raise ValueError("_HybridScaler needs column names when `only` is set")
            is_bin &= np.array([n in self.only for n in names])
        self.bin_idx = np.where(is_bin)[0]
        self.cont_idx = np.where(~is_bin)[0]
        if len(self.cont_idx):
            self.robust.fit(X[:, self.cont_idx])
        p = X[:, self.bin_idx].mean(axis=0) if len(self.bin_idx) else np.array([])
        self.bin_mean = p.astype(np.float32)
        self.bin_std = np.maximum(np.sqrt(p * (1 - p)), self.std_floor).astype(np.float32)
        return self

    def transform(self, X: np.ndarray) -> np.ndarray:
        out = np.empty_like(X, dtype=np.float32)
        if len(self.cont_idx):
            out[:, self.cont_idx] = self.robust.transform(X[:, self.cont_idx])
        if len(self.bin_idx):
            out[:, self.bin_idx] = (X[:, self.bin_idx] - self.bin_mean) / self.bin_std
        return out

    def fit_transform(self, X: np.ndarray, names=None) -> np.ndarray:
        return self.fit(X, names).transform(X)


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
        self.scaler       = _HybridScaler()
        self.net          = None
        self.feature_cols = None
        self.train_losses = []
        self.is_trained   = False
        # New (v2) calibration: sigmoid on z-scored log1p(error)
        self._log_mu    = None
        self._log_sigma = None
        # Kept for reference / backward-compatible diagnostics only.
        # score() no longer uses these.
        self._err_p1  = None
        self._err_p99 = None
        torch.manual_seed(random_state)

    def fit(self, df: pd.DataFrame):
        self.feature_cols = _feat_cols(df)

        # CRITICAL: train only on normal records
        train = df[df["is_attack"] == 0] if "is_attack" in df.columns else df
        print(f"  [AE] Training on {len(train):,} normal records only")
        print(f"  [AE] Architecture: {len(self.feature_cols)}→64→32→16→32→64→{len(self.feature_cols)}")
        print(f"  [AE] Device: {self.device}  Epochs: {self.epochs}")

        Xraw  = train[self.feature_cols].values.astype(np.float32)
        if isinstance(self.scaler, _HybridScaler):
            X = self.scaler.fit_transform(Xraw, self.feature_cols)
        else:
            X = self.scaler.fit_transform(Xraw)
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

        # Calibrate using the TRAINING reconstruction-error distribution only.
        train_errors = self._errors(train)
        self._err_p1  = float(np.percentile(train_errors, 1))
        self._err_p99 = float(np.percentile(train_errors, 99))

        log_err = np.log1p(train_errors)
        self._log_mu    = float(log_err.mean())
        self._log_sigma = float(log_err.std() or 1e-6)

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
        """Return anomaly score in (0,1). 1 = most anomalous.
        Uses a sigmoid on the z-scored log1p(reconstruction error), with
        mean/std fixed at TRAINING time (never recomputed from the data
        being scored). Unlike a hard clip, this never ties unrelated
        error magnitudes to the same value, so ranking (and ROC-AUC)
        survives even when a dataset's error scale differs a lot from
        the training scale."""
        if self._log_mu is None or self._log_sigma is None:
            raise RuntimeError(
                "Model was saved without v2 (sigmoid) calibration. "
                "Re-run recalibrate.py to fix this model."
            )
        e = self._errors(df)
        z = (np.log1p(e) - self._log_mu) / (self._log_sigma + 1e-9)
        return 1.0 / (1.0 + np.exp(-z))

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
                "log_mu": self._log_mu, "log_sigma": self._log_sigma,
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
        obj._err_p1    = s.get("err_p1")
        obj._err_p99   = s.get("err_p99")
        obj._log_mu    = s.get("log_mu")
        obj._log_sigma = s.get("log_sigma")
        obj.is_trained = True
        return obj
