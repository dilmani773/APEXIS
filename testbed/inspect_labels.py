"""
Diagnostic: inspect actual IP addresses behind the credential-stuffing
and endpoint-scanning rows, to see why label_attacks.py produced
unexpected counts.

Run from the testbed folder:
    python inspect_labels.py
"""
import pandas as pd

df = pd.read_csv("testbed_logs.csv")

print("=" * 60)
print("Unique IPs seen in the whole log, with row counts:")
print(df["ip_address"].value_counts())

print("\n" + "=" * 60)
print("/auth/login rows by status_code and ip_address:")
login_rows = df[df["endpoint"] == "/auth/login"]
print(login_rows.groupby(["ip_address", "status_code"]).size())

print("\n" + "=" * 60)
print("404 rows by ip_address:")
notfound = df[df["status_code"] == 404]
print(notfound.groupby("ip_address").size())

print("\n" + "=" * 60)
print("Sample of 404 rows (first 20), showing which endpoints were hit:")
print(notfound[["ip_address", "endpoint", "session_id", "timestamp"]].head(20).to_string())