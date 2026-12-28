"""
Runtime of each APEXIS stage on one real Round 4 run (for the paper's
implementation table). Uses the frozen model. Report generation calls Groq
for 5 alerts only (to save the daily token limit).

Usage (project root, GROQ_API_KEY set):
    python testbed\\measure_runtime.py testbed\\testbed_logs_run1_labeled.csv
Writes testbed\\runtime.json
"""
import json
import os
import platform
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd

sys.path.insert(0, str(Path(__file__).parent.parent))
from brain.models.ensemble import ApexisEnsemble          # noqa: E402
from brain.features.extractor import build_feature_matrix  # noqa: E402

MODELS = "brain/saved_models_frozen"
N_REPORTS = 5
CONTEXT = ["is_new_ip_for_user", "is_home_ip_deviation", "is_foreign_country_for_user",
           "ip_300s_req_count", "ip_300s_401_rate", "ip_300s_404_rate", "ip_300s_429_rate"]


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else "testbed/testbed_logs_run1_labeled.csv"
    out = {"machine": platform.platform(), "cpu": platform.processor(),
           "cpu_count": os.cpu_count(), "python": platform.python_version()}

    t = time.perf_counter(); ens = ApexisEnsemble.load(MODELS)
    out["load_models_s"] = time.perf_counter() - t

    raw = pd.read_csv(path)
    n = len(raw)
    t = time.perf_counter(); F = build_feature_matrix(raw, include_labels=True)
    out["features_s"] = time.perf_counter() - t

    t = time.perf_counter()
    s_if = ens.if_model.score(F); s_ae = ens.ae_model.score(F)
    s = ens.w_if * s_if + ens.w_ae * s_ae
    out["scoring_s"] = time.perf_counter() - t
    out["requests"] = n
    out["features_ms_per_1k"] = 1000 * out["features_s"] / n * 1000
    out["scoring_ms_per_1k"] = 1000 * out["scoring_s"] / n * 1000
    out["throughput_req_per_s"] = n / (out["features_s"] + out["scoring_s"])

    thr = json.loads((Path(MODELS) / "eval_results_test_split.json").read_text()
                     )["ensemble_results"]["Ensemble"]["best_threshold"]
    F = F.merge(raw[["request_id", "timestamp", "user_id", "ip_address", "method", "endpoint",
                     "status_code", "latency_ms", "payload_size_b", "user_agent",
                     "country_code"]], on="request_id", how="left", suffixes=("", "_raw"))
    flagged = np.where(s >= thr)[0]
    out["alerts"] = int(len(flagged))
    rng = np.random.default_rng(3)
    pick = rng.choice(flagged, size=min(N_REPORTS, len(flagged)), replace=False)

    from oracle.reporter import generate_report
    times = []
    for k, i in enumerate(pick, 1):
        r = F.iloc[i]
        alert = {k: r[k] for k in ("request_id", "timestamp", "user_id", "ip_address", "method",
                                   "endpoint", "status_code", "latency_ms", "payload_size_b",
                                   "user_agent", "country_code", "requests_in_session")}
        alert.update({c: float(r[c]) for c in CONTEXT})
        alert.update(threat_score=float(s[i]), if_score=float(s_if[i]), ae_score=float(s_ae[i]),
                     threat_level=ApexisEnsemble.threat_level(float(s[i])))
        t = time.perf_counter(); rep = generate_report(alert); dt = time.perf_counter() - t
        ok = not rep.startswith("[Oracle]")
        print(f"  report {k}: {dt:.2f}s  {'ok' if ok else rep[:80]}")
        if ok:
            times.append(dt)
        time.sleep(3)
    out["report_s_each"] = times
    out["report_s_median"] = float(np.median(times)) if times else None

    print("\n[runtime]")
    for k, v in out.items():
        print(f"  {k:<22} {v}")
    Path("testbed/runtime.json").write_text(json.dumps(out, indent=2))
    print("\n  Saved testbed/runtime.json")


if __name__ == "__main__":
    main()
