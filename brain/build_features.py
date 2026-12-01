"""
apexis.brain.build_features
~~~~~~~~~~~~~~~~~~~~~~~~~~~~
Regenerates the feature matrix from raw logs.
Run this any time extractor.py changes, or after regenerating raw data.

Usage:
    python brain/build_features.py
"""

import sys
from pathlib import Path
import pandas as pd

sys.path.insert(0, str(Path(__file__).parent.parent))

from brain.features.extractor import build_feature_matrix

RAW_PATH  = "data/raw/apexis_logs.csv"
OUT_PATH  = "data/processed/feature_matrix.parquet"

def main():
    print(f"[build_features] Loading raw logs from {RAW_PATH}...")
    df = pd.read_csv(RAW_PATH)
    print(f"  Loaded {len(df):,} rows × {df.shape[1]} columns")
    print(f"  Columns: {list(df.columns)}")

    build_feature_matrix(df, include_labels=True, save_path=OUT_PATH)
    print(f"\n[build_features] Done. Saved to {OUT_PATH}")

if __name__ == "__main__":
    main()