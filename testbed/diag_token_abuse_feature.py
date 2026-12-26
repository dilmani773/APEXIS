"""
Diagnostic: does is_home_ip_deviation (and is_new_ip_for_user) actually
fire on token_abuse rows in the test split, or is the feature silently
not triggering as designed?

Run from your project root (C:\\Users\\WW\\Desktop\\Projects\\APEXIS\\APEXIS):
    python testbed\\diag_token_abuse_feature.py
"""
import sys
from pathlib import Path
import pandas as pd

sys.path.insert(0, str(Path(__file__).parent.parent))

FEATURES_PATH = "data/processed/feature_matrix.parquet"
TEST_FRAC = 0.20

print("[diag] Loading feature matrix...")
df = pd.read_parquet(FEATURES_PATH)
df = df.sort_values("ts").reset_index(drop=True)

n = len(df)
test_start = int(n * (1 - TEST_FRAC))
test_df = df.iloc[test_start:].reset_index(drop=True)

print(f"  Test rows: {len(test_df):,}")

for col in ["is_new_ip_for_user", "is_home_ip_deviation"]:
    print(f"\n=== {col} ===")
    print("  Mean value by attack_type (1.0 = always flagged):")
    means = test_df.groupby(test_df["attack_type"].replace("", "normal"))[col].mean()
    for atype, m in means.sort_values(ascending=False).items():
        n_rows = (test_df["attack_type"].replace("", "normal") == atype).sum()
        print(f"    {atype:<22} n={n_rows:>7}  mean={m:.4f}")

# Deeper look: for token_abuse rows specifically, show the actual IP vs.
# what we'd expect the "home" IP to be, for a handful of example campaigns.
print("\n=== Token abuse: sample of raw rows ===")
ta = test_df[test_df["attack_type"] == "token_abuse"]
print(f"  Total token_abuse rows in test split: {len(ta)}")
if len(ta) > 0:
    print("  is_home_ip_deviation value counts:")
    print(ta["is_home_ip_deviation"].value_counts())
    print("\n  is_new_ip_for_user value counts:")
    print(ta["is_new_ip_for_user"].value_counts())
