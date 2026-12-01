"""
Removes the bad /auth/login rows created by the earlier broken Hydra runs
(before the server's JSON/form handling was fixed). These showed up as
404s because the request never reached the real login logic -- they are
not genuine data and should not be kept.

Run from the testbed folder:
    python clean_bad_login_rows.py
"""
import pandas as pd

df = pd.read_csv("testbed_logs.csv")
before = len(df)

bad = (df["endpoint"] == "/auth/login") & (df["status_code"] == 404)
print(f"Found {bad.sum()} contaminated /auth/login rows to remove.")

df_clean = df[~bad].reset_index(drop=True)
df_clean.to_csv("testbed_logs.csv", index=False)

print(f"Rows before: {before:,}  |  Rows after: {len(df_clean):,}")
print("Saved cleaned file back to testbed_logs.csv")