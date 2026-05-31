"""
APEXIS · Phase 2B — Threat Brain Training
──────────────────────────────────────────
Usage:
    python brain/train.py                     # full 501K dataset
    python brain/train.py --sample 80000      # quick test
    python brain/train.py --epochs 20         # custom epoch count
"""

import argparse, json, sys, time
from pathlib import Path
import pandas as pd
import numpy as np

sys.path.insert(0, str(Path(__file__).parent.parent))

from brain.models.isolation_forest import ApexisIsolationForest
from brain.models.autoencoder      import ApexisAutoencoder
from brain.models.ensemble         import ApexisEnsemble


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--features", default="data/processed/feature_matrix.parquet")
    parser.add_argument("--out",      default="brain/saved_models")
    parser.add_argument("--sample",   type=int, default=None)
    parser.add_argument("--epochs",   type=int, default=30)
    args = parser.parse_args()

    print(f"\n{'═'*58}")
    print(f"  APEXIS · Phase 2B — Threat Brain")
    print(f"{'═'*58}\n")

    # ── Load feature matrix
    t0 = time.time()
    print(f"[train] Loading feature matrix from {args.features}...")
    df = pd.read_parquet(args.features)
    print(f"  Loaded {len(df):,} records × {df.shape[1]} columns")

    if args.sample:
        df = df.sample(n=args.sample, random_state=42).reset_index(drop=True)
        print(f"  Sampled → {len(df):,} records")

    feat_cols = [c for c in df.columns
                 if c not in {"is_attack","attack_type","request_id"}
                 and pd.api.types.is_numeric_dtype(df[c])]
    print(f"  Feature cols: {len(feat_cols)}")
    print(f"  Attack records: {df['is_attack'].sum():,} ({df['is_attack'].mean():.1%})\n")

    # ── Train Isolation Forest
    print("[train] ── Step 1: Isolation Forest ──────────────────")
    if_model = ApexisIsolationForest(n_estimators=200, contamination=0.08)
    if_model.fit(df)

    # ── Train Autoencoder
    print("\n[train] ── Step 2: Autoencoder ───────────────────────")
    ae_model = ApexisAutoencoder(epochs=args.epochs, batch_size=2048, lr=1e-3)
    ae_model.fit(df)

    # ── Assemble ensemble
    print("\n[train] ── Step 3: Assembling Ensemble ───────────────")
    ensemble           = ApexisEnsemble(w_if=0.45, w_ae=0.55)
    ensemble.if_model  = if_model
    ensemble.ae_model  = ae_model
    ensemble.is_trained = True

    # ── Evaluate
    print("\n[train] ── Step 4: Evaluation ────────────────────────")
    results = ensemble.evaluate(df)

    # ── Save
    print(f"\n[train] ── Step 5: Saving Models ─────────────────────")
    ensemble.save(args.out)

    eval_path = Path(args.out) / "eval_results.json"
    with open(eval_path, "w") as f:
        json.dump(results, f, indent=2, default=str)
    print(f"  Eval results → {eval_path}")

    elapsed = time.time() - t0
    ens = results["Ensemble"]
    print(f"\n{'═'*58}")
    print(f"  Phase 2B Complete  ({elapsed/60:.1f} min)")
    print(f"  ┌─────────────────────────────────────┐")
    print(f"  │  ROC-AUC        : {ens['roc_auc']}              │")
    print(f"  │  Avg Precision  : {ens['avg_precision']}              │")
    print(f"  │  Best F1        : {ens['best_f1']}              │")
    print(f"  └─────────────────────────────────────┘")
    print(f"{'═'*58}\n")


if __name__ == "__main__":
    main()