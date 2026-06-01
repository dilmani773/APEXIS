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

from brain.models.ensemble import ApexisEnsemble
from brain.features.extractor import (
    _request_features, _rolling_stats,
    _unique_ips_per_user, _temporal_features,
)

MODEL_DIR = "brain/saved_models"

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
    df["ts"]          = pd.to_datetime(df["timestamp"])
    df = df.sort_values("ts").reset_index(drop=True)

    # Same feature pipeline as training
    req_f  = _request_features(df)
    ip_f   = _rolling_stats(df, "ip_address", [60, 300, 3600])
    user_f = _rolling_stats(df, "user_id",    [300, 3600])
    uip_f  = _unique_ips_per_user(df, [300, 3600])
    temp_f = _temporal_features(df)

    feature_df = pd.concat([req_f, ip_f, user_f, uip_f, temp_f], axis=1)

    if_scores  = ensemble.if_model.score(feature_df)
    ae_scores  = ensemble.ae_model.score(feature_df)
    ens_scores = ensemble.w_if * if_scores + ensemble.w_ae * ae_scores

    results = []
    for i, record in enumerate(records):
        score = float(ens_scores[i])
        level = ApexisEnsemble.threat_level(score)
        results.append({
            **record,
            "threat_score": round(score, 4),
            "threat_level": level,
            "if_score":     round(float(if_scores[i]), 4),
            "ae_score":     round(float(ae_scores[i]), 4),
            "is_flagged":   level in ("MEDIUM", "HIGH", "CRITICAL"),
        })

    return results