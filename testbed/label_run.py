"""
Label one Round 4 testbed run.

attack_runner.py gives every campaign the session id
"atk-<attack_type>-s<seed>-<k>", so labelling is a lookup, with no timestamp
matching and no 404-pattern guessing (Round 3 needed that for ffuf).

Run (PowerShell, from the testbed folder):
    python label_run.py testbed_logs_run1.csv
writes testbed_logs_run1_labeled.csv
"""
import sys
from pathlib import Path
import pandas as pd

src = Path(sys.argv[1] if len(sys.argv) > 1 else "testbed_logs.csv")
dst = src.with_name(src.stem + "_labeled.csv")

df = pd.read_csv(src)
sid = df["session_id"].astype(str)
is_att = sid.str.startswith("atk-")
df["is_attack"] = is_att.astype(int)
df["attack_type"] = ""
df.loc[is_att, "attack_type"] = sid[is_att].str.split("-").str[1]
df["campaign_id"] = ""
df.loc[is_att, "campaign_id"] = sid[is_att]
df.to_csv(dst, index=False)

print(f"Labeled {len(df):,} rows from {src}. Attack rows: {int(is_att.sum()):,} ({is_att.mean():.1%})")
print(df[is_att].groupby("attack_type")["campaign_id"].agg(["count", "nunique"])
      .rename(columns={"count": "rows", "nunique": "campaigns"}).to_string())
print(f"\nNormal rows: {int((~is_att).sum()):,}  "
      f"(good-bot rows: {int(sid.str.startswith('sess_goodbot_').sum()):,})")
print(f"Saved -> {dst}")
