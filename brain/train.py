import argparse, json, sys, time
from pathlib import Path
import pandas as pd
import numpy as np
from sklearn.metrics import precision_recall_curve, f1_score, precision_score, recall_score

sys.path.insert(0, str(Path(__file__).parent.parent))

from brain.models.isolation_forest import ApexisIsolationForest
from brain.models.autoencoder      import ApexisAutoencoder
from brain.models.ensemble         import ApexisEnsemble


def rule_based_baseline(df: pd.DataFrame) -> np.ndarray:
    flag = (
        (df.get("ip_60s_401_rate", 0) > 0.5) &
        (df.get("ip_60s_req_count", 0) >= 10)
    ) | (
        df.get("ip_60s_429_rate", 0) > 0.5
    )
    return flag.astype(int).values


def best_f1(y, scores):
    prec, rec, thr = precision_recall_curve(y, scores)
    f1 = 2 * prec * rec / (prec + rec + 1e-8)
    return float(f1[np.argmax(f1)])


def blocked_cv_weight_search(trainval_df: pd.DataFrame, n_folds: int, epochs: int, seed: int):
    """
    Expanding-window temporal CV: fold k trains on all data before block k,
    validates on block k. Never touches the test set.
    """
    n = len(trainval_df)
    fold_bounds = np.linspace(0, n, n_folds + 2).astype(int)  # +2: need an initial train chunk before first val fold

    weight_grid = np.round(np.arange(0.0, 1.01, 0.1), 2)
    fold_f1s = {w: [] for w in weight_grid}

    print(f"\n[cv] Running {n_folds}-fold expanding-window temporal CV for weight selection...")

    for k in range(1, n_folds + 1):
        train_end = fold_bounds[k]
        val_start = fold_bounds[k]
        val_end   = fold_bounds[k + 1]

        fold_train = trainval_df.iloc[:train_end].reset_index(drop=True)
        fold_val   = trainval_df.iloc[val_start:val_end].reset_index(drop=True)

        if fold_val["is_attack"].sum() == 0 or len(fold_train) < 5000:
            print(f"  Fold {k}: skipped (insufficient data/attacks)")
            continue

        print(f"  Fold {k}: train={len(fold_train):,} rows, val={len(fold_val):,} rows "
              f"({fold_val['ts'].min()} → {fold_val['ts'].max()})")

        if_m = ApexisIsolationForest(n_estimators=200, contamination=0.08, random_state=seed)
        if_m.fit(fold_train)
        ae_m = ApexisAutoencoder(epochs=epochs, batch_size=2048, lr=1e-3, random_state=seed)
        ae_m.fit(fold_train)

        if_s = if_m.score(fold_val)
        ae_s = ae_m.score(fold_val)
        y    = fold_val["is_attack"].values

        for w in weight_grid:
            combo = w * if_s + (1 - w) * ae_s
            fold_f1s[w].append(best_f1(y, combo))

    avg_f1 = {w: (np.mean(f1s) if f1s else -1) for w, f1s in fold_f1s.items()}
    print("\n  Weight  |  Mean CV F1  (across folds)")
    for w in weight_grid:
        marker = ""
        print(f"    {w:.1f}   |   {avg_f1[w]:.4f}{marker}")

    best_w = max(avg_f1, key=avg_f1.get)
    print(f"\n  Selected weight (blocked CV): w_if={best_w:.2f}  w_ae={1-best_w:.2f}  "
          f"(mean CV F1={avg_f1[best_w]:.4f})")

    return round(best_w, 2), round(1 - best_w, 2), avg_f1


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--features", default="data/processed/feature_matrix.parquet")
    parser.add_argument("--out",      default="brain/saved_models")
    parser.add_argument("--epochs",   type=int, default=30)
    parser.add_argument("--test_frac", type=float, default=0.20)
    parser.add_argument("--cv_folds", type=int, default=4)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()

    print(f"[train] Loading feature matrix from {args.features}...")
    df = pd.read_parquet(args.features)
    df = df.sort_values("ts").reset_index(drop=True)
    print(f"  Loaded {len(df):,} records × {df.shape[1]} columns")

    n = len(df)
    test_start = int(n * (1 - args.test_frac))
    trainval_df = df.iloc[:test_start].reset_index(drop=True)
    test_df     = df.iloc[test_start:].reset_index(drop=True)

    print(f"  Train+Val pool: {len(trainval_df):,} rows "
          f"({trainval_df['ts'].min()} → {trainval_df['ts'].max()})")
    print(f"  Test (held out, untouched until final eval): {len(test_df):,} rows "
          f"({test_df['ts'].min()} → {test_df['ts'].max()})")

    # ── Blocked temporal CV for weight selection (test never touched) ──
    w_if_final, w_ae_final, cv_results = blocked_cv_weight_search(
        trainval_df, n_folds=args.cv_folds, epochs=args.epochs, seed=args.seed
    )

    # ── Fit final models on the FULL train+val pool ──
    print("\n[train] Fitting final Isolation Forest on full train+val pool...")
    if_model = ApexisIsolationForest(n_estimators=200, contamination=0.08, random_state=args.seed)
    if_model.fit(trainval_df)

    print("\n[train] Fitting final Autoencoder on full train+val pool...")
    ae_model = ApexisAutoencoder(epochs=args.epochs, batch_size=2048, lr=1e-3, random_state=args.seed)
    ae_model.fit(trainval_df)

    ensemble = ApexisEnsemble(w_if=w_if_final, w_ae=w_ae_final)
    ensemble.if_model, ensemble.ae_model, ensemble.is_trained = if_model, ae_model, True

    # ── Evaluate on TEST exactly once ──
    print("\n[train] Evaluating on held-out TEST split (final, single run)...")
    results = ensemble.evaluate(test_df)

    print("\n[train] Rule-based baseline on TEST split...")
    y_test = test_df["is_attack"].values
    baseline_pred = rule_based_baseline(test_df)
    baseline_metrics = dict(
        precision=round(precision_score(y_test, baseline_pred), 4),
        recall=round(recall_score(y_test, baseline_pred), 4),
        f1=round(f1_score(y_test, baseline_pred), 4),
    )
    print(f"  Baseline — Precision: {baseline_metrics['precision']}  Recall: {baseline_metrics['recall']}  F1: {baseline_metrics['f1']}")

    ensemble.save(args.out)
    with open(Path(args.out) / "eval_results_test_split.json", "w") as f:
        json.dump({
            "ensemble_results": results,
            "baseline": baseline_metrics,
            "selected_weights": {"w_if": w_if_final, "w_ae": w_ae_final},
            "cv_mean_f1_per_weight": {str(k): round(v, 4) for k, v in cv_results.items()},
            "split": {"trainval_rows": len(trainval_df), "test_rows": len(test_df),
                      "cv_folds": args.cv_folds, "seed": args.seed},
        }, f, indent=2, default=str)
    print(f"\n  Saved → {Path(args.out) / 'eval_results_test_split.json'}")


if __name__ == "__main__":
    main()