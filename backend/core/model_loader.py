"""
apexis.backend.core.model_loader
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
Loads trained Phase 2B models at application startup.
Uses a singleton pattern — models are loaded ONCE into memory,
then reused for every request. No per-request disk I/O.
"""

import sys
import pandas as pd
import numpy as np
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent.parent))

import json
from brain.models.ensemble import ApexisEnsemble
from brain.features.extractor import build_feature_matrix

MODEL_DIR = "brain/saved_models"

# Context fields passed on to the Oracle with each alert (as in testbed/rag_eval.py)
CONTEXT_FEATURES = [
    "is_new_ip_for_user", "is_home_ip_deviation", "is_foreign_country_for_user",
    "ip_300s_req_count", "ip_300s_401_rate", "ip_300s_404_rate", "ip_300s_429_rate",
]


def alert_threshold() -> float:
    """Best-F1 ensemble threshold on the synthetic test split, saved by brain/train.py.
    The same fixed threshold is used in the paper's real-traffic evaluation."""
    try:
        p = Path(MODEL_DIR) / "eval_results_test_split.json"
        return float(json.loads(p.read_text())["ensemble_results"]["Ensemble"]["best_threshold"])
    except Exception:
        return 0.845

# Global singleton
_ensemble: ApexisEnsemble = None


def load_models() -> ApexisEnsemble:
    global _ensemble
    if _ensemble is None:
        print(f"[model_loader] Loading ensemble from {MODEL_DIR}...")
        _ensemble = ApexisEnsemble.load(MODEL_DIR)
        print("[model_loader] Models ready ✓")
    return _ensemble


def get_ensemble() -> ApexisEnsemble:
    if _ensemble is None:
        load_models()
    return _ensemble


def score_records(records: list) -> list:
    """
    Takes a list of raw log dicts, runs the full feature engineering
    pipeline, scores with the ensemble, returns enriched result dicts.
    """
    ensemble = get_ensemble()

    df = pd.DataFrame(records)
    df["is_attack"]   = 0
    df["attack_type"] = ""

    # The SAME feature pipeline as training (68 features, incl. identity and
    # timing features). History-based features only see the records in this
    # batch, so send a whole log window in one request.
    F = build_feature_matrix(df, include_labels=True).set_index("request_id")
    F = F.loc[df["request_id"].values]

    if_scores  = ensemble.if_model.score(F)
    ae_scores  = ensemble.ae_model.score(F)
    ens_scores = ensemble.w_if * if_scores + ensemble.w_ae * ae_scores
    thr = alert_threshold()

    results = []
    for i, record in enumerate(records):
        score = float(ens_scores[i])
        level = ApexisEnsemble.threat_level(score)
        ctx = {c: float(F[c].iloc[i]) for c in CONTEXT_FEATURES}
        results.append({
            **record,
            **ctx,
            "threat_score": round(score, 4),
            "threat_level": level,
            "if_score":     round(float(if_scores[i]), 4),
            "ae_score":     round(float(ae_scores[i]), 4),
            "is_flagged":   score >= thr,      # same alert rule as the paper
        })

    return results
