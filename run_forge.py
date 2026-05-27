"""
APEXIS · Phase 1 — Data Forge
──────────────────────────────
Run this script to generate the full synthetic API log dataset.

Usage:
    python run_forge.py
    python run_forge.py --config forge/config.yaml
    python run_forge.py --quick   # generates 50K records for fast testing
"""

import argparse
import sys
import time
import yaml
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

from forge.log_generator import generate_dataset, save_dataset


def main():
    parser = argparse.ArgumentParser(description="APEXIS Data Forge")
    parser.add_argument("--config", default="forge/config.yaml")
    parser.add_argument(
        "--quick",
        action="store_true",
        help="Generate a small 50K dataset for quick testing"
    )
    args = parser.parse_args()

    # Load config
    with open(args.config) as f:
        cfg = yaml.safe_load(f)

    # Override for quick mode
    if args.quick:
        cfg["generation"]["total_records"] = 50_000
        cfg["output"]["raw_file"]    = "data/raw/apexis_logs_quick.csv"
        cfg["output"]["sample_file"] = "data/samples/apexis_sample_quick.csv"
        cfg["output"]["stats_file"]  = "data/raw/generation_stats_quick.json"
        print("  [forge] Quick mode: generating 50,000 records\n")

    t0 = time.time()
    df = generate_dataset(args.config)
    stats = save_dataset(df, cfg)

    elapsed = time.time() - t0
    print(f"\n{'═'*55}")
    print(f"  Forge complete in {elapsed:.1f}s")
    print(f"  Total records  : {stats['total_records']:,}")
    print(f"  Normal traffic : {stats['normal_records']:,}")
    print(f"  Attack traffic : {stats['attack_records']:,}  ({stats['attack_ratio']:.1%})")
    print(f"\n  Attack breakdown:")
    for atype, count in stats["attack_breakdown"].items():
        print(f"    {atype:<28} {count:>7,}")
    print(f"\n  Unique users   : {stats['unique_users']:,}")
    print(f"  Unique IPs     : {stats['unique_ips']:,}")
    print(f"  Unique endpoints: {stats['unique_endpoints']:,}")
    print(f"{'═'*55}\n")


if __name__ == "__main__":
    main()