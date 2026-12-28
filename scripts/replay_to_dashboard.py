"""
Replay one labelled Round 4 testbed run into the running APEXIS backend, so the
dashboard shows real alerts (for the paper's dashboard screenshot).

The whole run is sent in ONE /ingest request, because history-based features
(user's usual IP and country, rolling windows) only see the records of a batch.
Labels (is_attack, attack_type, campaign_id) are removed before sending.

Usage (project root, backend running; set APEXIS_API if it is not on port 8000):
    python scripts\\replay_to_dashboard.py testbed\\testbed_logs_run1_labeled.csv
"""
import json
import sys
import urllib.request

import pandas as pd

import os
URL = os.environ.get("APEXIS_API", "http://localhost:8000") + "/ingest"
FIELDS = ["request_id", "timestamp", "user_id", "ip_address", "method", "endpoint",
          "status_code", "latency_ms", "payload_size_b", "user_agent", "auth_method",
          "country_code", "session_id", "requests_in_session"]


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else "testbed/testbed_logs_run1_labeled.csv"
    df = pd.read_csv(path)[FIELDS].copy()
    for c in ("user_id", "ip_address", "method", "endpoint", "user_agent",
              "auth_method", "country_code", "session_id"):
        df[c] = df[c].fillna("").astype(str)
    for c in ("status_code", "latency_ms", "payload_size_b", "requests_in_session"):
        df[c] = df[c].fillna(0).round().astype(int)
    body = json.dumps({"records": df.to_dict(orient="records")}).encode()
    print(f"[replay] sending {len(df):,} records from {path} ...")
    req = urllib.request.Request(URL, data=body, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=600) as r:
        out = json.loads(r.read())
    print(f"[replay] processed={out['processed']:,}  alerts stored={out['flagged']:,}")
    print("[replay] Open http://localhost:3000 and refresh.")


if __name__ == "__main__":
    main()
