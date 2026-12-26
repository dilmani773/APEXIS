"""
Diagnostic: why did the new Autoencoder scaler help on synthetic data but
hurt on the real Round 3 testbed data?

Prints, for every binary (0/1) feature:
  - its rate in synthetic NORMAL rows, real NORMAL rows, real ATTACK rows
  - its scaled value when it is 1 (how "loud" the new scaler makes it)
and, for every feature, how much it adds to the Autoencoder's
reconstruction error on synthetic normal vs real normal rows.

Run from your project root:
    python testbed\\diag_real_shift.py
"""
import sys
from pathlib import Path
import numpy as np
import pandas as pd
import torch

sys.path.insert(0, str(Path(__file__).parent.parent))

from brain.models.ensemble import ApexisEnsemble
from brain.features.extractor import build_feature_matrix

ens = ApexisEnsemble.load("brain/saved_models")
ae = ens.ae_model
cols = ae.feature_cols
sc = ae.scaler

syn = pd.read_parquet("data/processed/feature_matrix.parquet").sort_values("ts")
syn = syn.iloc[: int(len(syn) * 0.8)]                      # training part
syn_n = syn[syn["is_attack"] == 0].sample(50000, random_state=0)

raw = pd.read_csv("testbed/testbed_logs_labeled.csv")
real = build_feature_matrix(raw, include_labels=True)
real_n = real[real["is_attack"] == 0]
real_a = real[real["is_attack"] == 1]

print("\n=== Binary features: rate of value 1 ===")
print(f"  {'feature':<28} {'syn_norm':>9} {'real_norm':>9} {'real_att':>9} {'z_when_1':>9}")
bin_names = [cols[i] for i in sc.bin_idx]
for j, name in enumerate(bin_names):
    z1 = (1 - sc.bin_mean[j]) / sc.bin_std[j]
    print(f"  {name:<28} {syn_n[name].mean():>9.4f} {real_n[name].mean():>9.4f} "
          f"{real_a[name].mean():>9.4f} {z1:>9.2f}")


def per_feature_err(df):
    X = sc.transform(df[cols].values.astype(np.float32))
    ae.net.eval()
    out = np.zeros(len(cols))
    with torch.no_grad():
        for i in range(0, len(X), 4096):
            b = torch.tensor(X[i:i + 4096]).to(ae.device)
            out += ((ae.net(b) - b) ** 2).sum(dim=0).cpu().numpy()
    return out / len(X)


e_syn = per_feature_err(syn_n)
e_real = per_feature_err(real_n)
e_att = per_feature_err(real_a)

print("\n=== Top 15 features by reconstruction error on REAL NORMAL rows ===")
print(f"  {'feature':<28} {'syn_norm':>10} {'real_norm':>10} {'real_att':>10}")
for i in np.argsort(-e_real)[:15]:
    print(f"  {cols[i]:<28} {e_syn[i]:>10.3f} {e_real[i]:>10.3f} {e_att[i]:>10.3f}")

print(f"\n  Mean total error  syn_norm={e_syn.mean():.4f}  "
      f"real_norm={e_real.mean():.4f}  real_att={e_att.mean():.4f}")
print("\n[diag] Done.")
