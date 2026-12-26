"""
Keep only the rows of one Round 4 run from a testbed log file that also
contains older traffic (for example rows appended to an existing file).

Good bots (session ids "sess_goodbot_...") exist only in locustfile_v3, and
Locust starts all its users within the first minute, so the first good-bot
request marks the start of the Round 4 run. Rows from more than 60 s before
it are dropped.

Run (PowerShell, from the testbed folder):
    python trim_run.py testbed_logs_run1.csv
writes testbed_logs_run1_trimmed.csv; then label that file:
    python label_run.py testbed_logs_run1_trimmed.csv
"""
import sys
from pathlib import Path
import pandas as pd

src = Path(sys.argv[1])
dst = src.with_name(src.stem + "_trimmed.csv")
df = pd.read_csv(src)
ts = pd.to_datetime(df["timestamp"], format="ISO8601", utc=True)
bots = df["session_id"].astype(str).str.startswith("sess_goodbot_")
if not bots.any():
    sys.exit("No good-bot rows found: this file has no locustfile_v3 traffic.")
start = ts[bots].min() - pd.Timedelta(seconds=60)
keep = ts >= start
df[keep].to_csv(dst, index=False)
mins = (ts[keep].max() - ts[keep].min()).total_seconds() / 60
print(f"Run start (first good bot - 60 s): {start}")
print(f"Kept {int(keep.sum()):,} rows, dropped {int((~keep).sum()):,} older rows")
print(f"Kept time range: {ts[keep].min()} -> {ts[keep].max()}  ({mins:.1f} min, "
      f"{keep.sum() / max(mins, 1e-9):.0f} rows/min)")
print(f"Saved -> {dst}")
