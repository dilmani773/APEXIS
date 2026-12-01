"""
Label real testbed traffic as attack/normal based on session_id.

Because every attack command in ATTACK_COMMANDS.md sets a distinctive
X-Session-Id (e.g. sess_burst_attacker, sess_exfil_attacker), labeling is
just a lookup -- no manual timestamp matching needed.

Run AFTER testbed_logs.csv has been populated by Locust + the attack commands:
    python3 label_attacks.py
"""

import pandas as pd

SESSION_TO_ATTACK_TYPE = {
    # session_id prefix (startswith match) -> attack_type
    "sess_burst_attacker": "rate_limit_abuse",
    "sess_exfil_attacker": "data_exfiltration",
    "sess_token_abuse": "token_abuse",
    "sess_scraper_bot": "bot_scraping",
    "sess_credstuff_attacker": "credential_stuffing",
    # ffuf doesn't set X-Session-Id, so endpoint_scanning is still
    # identified by pattern below instead.
}

df = pd.read_csv("testbed_logs.csv")
df["is_attack"] = 0
df["attack_type"] = ""

# 1) Sessions with explicit attacker session IDs
for prefix, atype in SESSION_TO_ATTACK_TYPE.items():
    mask = df["session_id"].astype(str).str.startswith(prefix)
    df.loc[mask, "is_attack"] = 1
    df.loc[mask, "attack_type"] = atype

# 3) Endpoint scanning: ffuf generates many distinct 404s from the same IP.
#    Exclude /auth/login so this never overwrites credential-stuffing rows.
notfound = df[(df["status_code"] == 404) & (df["endpoint"] != "/auth/login")]
scan_counts = notfound.groupby("ip_address").size()
scanning_ips = scan_counts[scan_counts >= 5].index
mask = df["ip_address"].isin(scanning_ips) & (df["status_code"] == 404) & (df["endpoint"] != "/auth/login")
df.loc[mask, "is_attack"] = 1
df.loc[mask, "attack_type"] = "endpoint_scanning"

df.to_csv("testbed_logs_labeled.csv", index=False)

n_attack = df["is_attack"].sum()
print(f"Labeled {len(df):,} rows. Attack rows: {n_attack:,} ({n_attack/len(df):.1%})")
print(df[df["is_attack"] == 1]["attack_type"].value_counts())
print("\nSaved -> testbed_logs_labeled.csv")
print("\nReview this file before trusting it -- spot check a few rows per")
print("attack_type to confirm the labeling actually matches what you ran.")