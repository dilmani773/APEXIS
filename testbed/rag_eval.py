"""
RAG explanation evaluation, step 1: generate reports for a stratified sample
of real Round 4 alerts, and write a BLIND scoring sheet.

Sample (fixed seed): from the Round 4 labelled runs, every request the
frozen ensemble flags at the fixed synthetic threshold (best-F1 on the synthetic test split) is a
candidate. For each attack type, N_PER_TYPE alerts are drawn, spread over
different campaigns where possible; N_FP flagged NORMAL requests (false
positives) are drawn too, to see what the reporter says about them.

For each alert the real APEXIS reporter (oracle/reporter.py) is called, so
this evaluates the system exactly as deployed. Outputs (in testbed/rag_eval/):
  rag_eval_sheet.csv  BLIND: alert summary + report + empty columns you fill in.
                      The true label is NOT in this file, so judging is not
                      biased by knowing the answer.
  rag_eval_key.csv    hidden answer key: true type, campaign, retrieved passages,
                      and whether the right attack-pattern passage was retrieved.
  rag_eval_raw.json   everything, for the record.

Needs:  python -m pip install groq        and a Groq API key:
        $env:GROQ_API_KEY="gsk_..."        (PowerShell, same window)

Run from the project root:
    python testbed\\rag_eval.py testbed\\testbed_logs_run1_labeled.csv testbed\\testbed_logs_run2_labeled.csv testbed\\testbed_logs_run3_labeled.csv
"""
import argparse
import hashlib
import json
import os
import random
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd

sys.path.insert(0, str(Path(__file__).parent.parent))

from brain.models.ensemble import ApexisEnsemble
from brain.features.extractor import build_feature_matrix
from oracle.reporter import generate_report, _build_query
from oracle.retriever import get_retriever

THRESHOLD = None   # ensemble threshold from the synthetic test split, read in main()
EXPECTED_PATTERN = {       # knowledge-base passage that matches each attack type
    "credential_stuffing": "Credential Stuffing Attack Pattern",
    "bot_scraping": "Bot Scraping Attack Pattern",
    "rate_limit_abuse": "Rate Limit Abuse Pattern",
    "token_abuse": "Token Abuse / Stolen Credential Pattern",
    "endpoint_scanning": "Endpoint Scanning Pattern",
    "data_exfiltration": "Data Exfiltration Pattern",
}
CONTEXT_FEATURES = ["is_foreign_country_for_user", "is_home_ip_deviation", "is_new_ip_for_user",
                    "ip_300s_req_count", "ip_300s_401_rate", "ip_300s_404_rate",
                    "ip_300s_429_rate", "requests_in_session"]
RAW_FIELDS = ["request_id", "timestamp", "ip_address", "user_id", "endpoint", "method",
              "status_code", "latency_ms", "payload_size_b", "country_code", "user_agent"]


def _retry_wait(msg):
    """Seconds to wait before retrying, from Groq's "try again in 1m2.5s"."""
    import re
    m = re.search(r"try again in (?:(\d+)h)?(?:(\d+)m)?(?:([\d.]+)s)?", msg)
    if not m or not any(m.groups()):
        return 30.0
    h, mi, se = (float(x) if x else 0.0 for x in m.groups())
    return h * 3600 + mi * 60 + se + 2


def _save_cache(path, cache):
    path.write_text(json.dumps(cache, indent=1), encoding="utf-8")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("runs", nargs="+")
    ap.add_argument("--models", default="brain/saved_models_frozen")
    ap.add_argument("--n-per-type", type=int, default=6)
    ap.add_argument("--n-fp", type=int, default=9)
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--out", default="testbed/rag_eval")
    ap.add_argument("--sleep", type=float, default=3.0, help="seconds between API calls")
    a = ap.parse_args()

    if not os.environ.get("GROQ_API_KEY"):
        sys.exit('GROQ_API_KEY is not set. In PowerShell:  $env:GROQ_API_KEY="gsk_..."')

    rng = random.Random(a.seed)
    global THRESHOLD
    ens = ApexisEnsemble.load(a.models)
    THRESHOLD = float(json.loads((Path(a.models) / "eval_results_test_split.json").read_text())
                      ["ensemble_results"]["Ensemble"]["best_threshold"])
    print(f"  ensemble threshold (synthetic test split): {THRESHOLD:.4f}")
    cand = []
    for k, path in enumerate(a.runs, 1):
        raw = pd.read_csv(path)
        F = build_feature_matrix(raw, include_labels=True)
        s_if = ens.if_model.score(F); s_ae = ens.ae_model.score(F)
        F["s_if"], F["s_ae"] = s_if, s_ae
        F["score"] = ens.w_if * s_if + ens.w_ae * s_ae
        F = F.merge(raw[RAW_FIELDS + ["campaign_id"]], on="request_id", how="left",
                    suffixes=("", "_raw"))
        F["run"] = k
        cand.append(F[F["score"] >= THRESHOLD])
    C = pd.concat(cand, ignore_index=True)
    print(f"[rag_eval] flagged requests across runs: {len(C):,}")

    picks = []
    for atype in EXPECTED_PATTERN:
        rows = C[C["attack_type"] == atype]
        camps = list(rows["campaign_id"].unique())
        rng.shuffle(camps)
        chosen, i = [], 0
        while len(chosen) < a.n_per_type and len(rows) > len(chosen):
            camp = camps[i % len(camps)]
            pool = rows[(rows["campaign_id"] == camp) & ~rows.index.isin(chosen)]
            if len(pool):
                chosen.append(pool.index[rng.randrange(len(pool))])
            i += 1
        picks += [(idx, atype) for idx in chosen]
        print(f"  {atype:<22} candidates={len(rows):>5}  picked={len(chosen)}")
    fp = C[C["is_attack"] == 0]
    fp_idx = rng.sample(list(fp.index), min(a.n_fp, len(fp)))
    picks += [(idx, "normal") for idx in fp_idx]
    print(f"  {'normal (false positive)':<22} candidates={len(fp):>5}  picked={len(fp_idx)}")
    rng.shuffle(picks)

    retriever = get_retriever()
    out = Path(a.out); out.mkdir(parents=True, exist_ok=True)
    # Reports already generated (by request_id) are kept here, so a run that
    # stops on the Groq rate limit can be started again and continues.
    cache_path = out / "report_cache.json"
    cache = json.loads(cache_path.read_text(encoding="utf-8")) if cache_path.exists() else {}
    if cache:
        print(f"  reusing {len(cache)} reports from {cache_path}")
    records = []
    for n, (idx, truth) in enumerate(picks, 1):
        r = C.loc[idx]
        score = float(r["score"])
        alert = {f: (r[f] if pd.notna(r[f]) else None) for f in RAW_FIELDS}
        alert["status_code"] = int(r["status_code"])
        # The testbed logs anonymous requests as "anon_" + session id, and the
        # attack runner's session ids contain the attack type
        # ("atk-bot_scraping-s3-0"). The language model would read the label
        # from the user name, so every anonymous id (normal or attack) is
        # replaced by a short hash. Detection never uses this text.
        uid = str(alert.get("user_id") or "")
        if uid.startswith("anon_"):
            alert["user_id"] = "anon_" + hashlib.sha256(uid.encode()).hexdigest()[:8]
        alert.update({f: float(r[f]) for f in CONTEXT_FEATURES})
        alert.update(threat_score=score, if_score=float(r["s_if"]), ae_score=float(r["s_ae"]),
                     threat_level=ApexisEnsemble.threat_level(score))
        query = _build_query(alert)
        titles = [c["title"] for c in retriever.retrieve(query, top_k=3)]
        key = str(alert["request_id"])
        if key in cache:                    # done in an earlier run: reuse
            report = cache[key]
        else:
            report = generate_report(alert)
            for attempt in range(4):   # retry on rate limit / transient errors
                if not report.startswith("[Oracle]"):
                    break
                wait = _retry_wait(report)
                print(f"    retry {attempt + 1} in {wait:.0f}s: {report[:160]}")
                if wait > 900:
                    _save_cache(cache_path, cache)
                    sys.exit(f"\n[rag_eval] Groq limit needs a wait of {wait / 60:.0f} min "
                             f"(probably the daily token limit). {len(cache)} reports are saved "
                             f"in {cache_path}. Run the same command again later; it continues "
                             f"from where it stopped.")
                time.sleep(wait)
                report = generate_report(alert)
            if not report.startswith("[Oracle]"):
                cache[key] = report
                _save_cache(cache_path, cache)
            time.sleep(a.sleep)
        rec = dict(eval_id=f"E{n:02d}", truth=truth, run=int(r["run"]),
                   campaign_id=r["campaign_id"] if isinstance(r["campaign_id"], str) else "",
                   retrieved=" | ".join(titles),
                   retrieval_hit=(EXPECTED_PATTERN.get(truth) in titles) if truth != "normal" else None,
                   alert=alert, report=report)
        records.append(rec)
        print(f"  [{n:>2}/{len(picks)}] {rec['eval_id']} report: {len(report)} chars")

    sheet = pd.DataFrame([{
        "eval_id": r["eval_id"],
        "endpoint": r["alert"]["endpoint"], "status": r["alert"]["status_code"],
        "user_agent": r["alert"]["user_agent"], "country": r["alert"]["country_code"],
        "foreign_country": int(r["alert"]["is_foreign_country_for_user"]),
        "unusual_ip": int(r["alert"]["is_home_ip_deviation"]),
        "ip_5min_requests": int(r["alert"]["ip_300s_req_count"]),
        "report": r["report"],
        "named_attack_type": "", "named_owasp": "", "unsupported_claims": "",
        "actionable": "", "notes": "",
    } for r in records])
    sheet.to_csv(out / "rag_eval_sheet.csv", index=False, encoding="utf-8-sig")
    pd.DataFrame([{k: r[k] for k in ("eval_id", "truth", "run", "campaign_id", "retrieved",
                                     "retrieval_hit")} for r in records]
                 ).to_csv(out / "rag_eval_key.csv", index=False, encoding="utf-8-sig")
    (out / "rag_eval_raw.json").write_text(json.dumps(records, indent=2, default=str), encoding="utf-8")
    failed = sum(r["report"].startswith("[Oracle]") for r in records)
    print(f"\n[rag_eval] {len(records)} reports written to {out}  (failed: {failed})")
    print("  Fill in rag_eval_sheet.csv WITHOUT opening rag_eval_key.csv, then run rag_eval_score.py")


if __name__ == "__main__":
    main()
