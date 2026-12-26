"""
Campaign-level evaluation.

Row-level recall treats every request as an independent sample, but the
requests of one attack campaign are not independent: one bot-scraping run
is 300-1200 rows. This script instead reports, per attack type:

  - campaigns       how many campaigns
  - detected        how many had at least one request flagged
  - med_req / max_req   requests sent before the first flag (1 = first one)
  - med_sec         seconds from the campaign's first request to its first flag

Synthetic data: campaigns come from the generator's campaign_id column, and
only campaigns that START inside the held-out test period are counted.
Real testbed data has no campaign_id, so consecutive attack rows of the same
type with less than 60 s between them are treated as one campaign.

Run from your project root:
    python testbed\\campaign_metrics.py
"""
import sys
from pathlib import Path
import numpy as np
import pandas as pd

sys.path.insert(0, str(Path(__file__).parent.parent))

from brain.models.ensemble import ApexisEnsemble
from brain.features.extractor import build_feature_matrix

SAVED_DIR = "brain/saved_models"
FEATURES_PATH = "data/processed/feature_matrix.parquet"
RAW_PATH = "data/raw/apexis_logs.csv"
REAL_PATH = Path("testbed/testbed_logs_labeled.csv")
TEST_FRAC = 0.20
SPLIT_GAP_S = 60


def derive_campaigns(df: pd.DataFrame) -> pd.Series:
    """For data without campaign_id: split each attack type's rows at gaps."""
    att = df[df["is_attack"] == 1].sort_values("ts")
    gap = att.groupby("attack_type")["ts"].diff().dt.total_seconds()
    new = gap.isna() | (gap > SPLIT_GAP_S)
    cid = att["attack_type"] + "_" + new.groupby(att["attack_type"]).cumsum().astype(str)
    return cid.reindex(df.index)


def campaign_table(name, df, scores, thr):
    df = df.assign(score=scores, flag=scores >= thr)
    normal = df["is_attack"] == 0
    print(f"\n{'=' * 72}\n  {name}  (threshold={thr:.3f}, row FPR={df.loc[normal, 'flag'].mean():.4f})\n{'=' * 72}")
    rows = []
    for (atype, cid), g in df[df["is_attack"] == 1].groupby(["attack_type", "campaign"]):
        g = g.sort_values("ts")
        hit = np.flatnonzero(g["flag"].values)
        if len(hit):
            first = hit[0]
            sec = (g["ts"].iloc[first] - g["ts"].iloc[0]).total_seconds()
            rows.append((atype, len(g), True, first + 1, sec))
        else:
            rows.append((atype, len(g), False, np.nan, np.nan))
    t = pd.DataFrame(rows, columns=["attack_type", "length", "detected", "req", "sec"])
    print(f"  {'attack_type':<22} {'campaigns':>9} {'detected':>9} {'med_req':>8} "
          f"{'max_req':>8} {'med_sec':>8} {'med_len':>8}")
    for atype, g in t.groupby("attack_type"):
        d = g[g["detected"]]
        print(f"  {atype:<22} {len(g):>9} {int(g['detected'].sum()):>9} "
              f"{d['req'].median():>8.0f} {d['req'].max():>8.0f} "
              f"{d['sec'].median():>8.1f} {g['length'].median():>8.0f}")
    return t


ensemble = ApexisEnsemble.load(SAVED_DIR)

# ── Synthetic ────────────────────────────────────────────────────────────────
print("[campaign] Synthetic test split...")
df = pd.read_parquet(FEATURES_PATH).sort_values("ts").reset_index(drop=True)
cut = int(len(df) * (1 - TEST_FRAC))
test_df = df.iloc[cut:].reset_index(drop=True)
test_start = test_df["ts"].min()

raw = pd.read_csv(RAW_PATH, usecols=["request_id", "timestamp", "campaign_id"])
if "campaign_id" not in raw.columns or raw["campaign_id"].isna().all():
    sys.exit("  raw logs have no campaign_id: regenerate with the updated forge (python run_forge.py)")
raw["ts"] = pd.to_datetime(raw["timestamp"], format="ISO8601")
starts = raw.dropna(subset=["campaign_id"]).groupby("campaign_id")["ts"].min()
inside = set(starts[starts >= test_start].index)

test_df = test_df.merge(raw[["request_id", "campaign_id"]], on="request_id", how="left")
test_df["campaign"] = test_df["campaign_id"]
res = ensemble.evaluate(test_df)
thr = res["Ensemble"]["best_threshold"]
scores = ensemble.score(test_df)
keep = (test_df["is_attack"] == 0) | test_df["campaign"].isin(inside)
campaign_table("SYNTHETIC TEST (campaigns starting in test period)",
               test_df[keep].reset_index(drop=True), scores[keep.values], thr)

# ── Real testbed ─────────────────────────────────────────────────────────────
if REAL_PATH.exists():
    print("\n[campaign] Real Round 3 testbed...")
    real = build_feature_matrix(pd.read_csv(REAL_PATH), include_labels=True)
    real["campaign"] = derive_campaigns(real)
    rres = ensemble.evaluate(real)
    rthr = rres["Ensemble"]["best_threshold"]
    campaign_table(f"REAL TESTBED (campaigns = same-type rows < {SPLIT_GAP_S}s apart)",
                   real, ensemble.score(real), rthr)

print("\n[campaign] Done.")
