"""
RAG explanation evaluation, step 2: score the filled-in blind sheet.

Columns you fill in rag_eval_sheet.csv (one row per report):
  named_attack_type   the attack type the REPORT says it is. One of:
                      credential_stuffing, bot_scraping, rate_limit_abuse,
                      token_abuse, endpoint_scanning, data_exfiltration,
                      none_or_unclear  (report does not commit to one type)
                      likely_benign    (report says the alert is probably not an attack)
  named_owasp         OWASP IDs the report names, e.g. "API2" or "API2;API4"
                      (leave empty if it names none)
  unsupported_claims  number of statements that are NOT backed by the alert
                      data shown or the retrieved context (e.g. "multiple IPs"
                      when only one IP is shown, invented numbers, a claim of
                      data theft with no export endpoint). 0 if none.
  actionable          yes / no: does it end with one concrete, doable action?

Run from the project root:
    python testbed\\rag_eval_score.py
"""
import sys
from pathlib import Path
import pandas as pd

D = Path(sys.argv[1] if len(sys.argv) > 1 else "testbed/rag_eval")
EXPECTED_OWASP = {   # from the knowledge base's "Related OWASP" lines
    "credential_stuffing": {"API2", "API4"}, "bot_scraping": {"API6"},
    "rate_limit_abuse": {"API4"}, "token_abuse": {"API2", "API5"},
    "endpoint_scanning": {"API8", "API9"}, "data_exfiltration": {"API1", "API3"},
}
TYPES = set(EXPECTED_OWASP) | {"none_or_unclear", "likely_benign"}

s = pd.read_csv(D / "rag_eval_sheet.csv", encoding="utf-8-sig")
k = pd.read_csv(D / "rag_eval_key.csv", encoding="utf-8-sig")
m = s.merge(k, on="eval_id")

m["named_attack_type"] = m["named_attack_type"].fillna("").str.strip().str.lower()
bad = m[~m["named_attack_type"].isin(TYPES)]
if len(bad):
    sys.exit(f"Fix named_attack_type in rows: {list(bad['eval_id'])} (allowed: {sorted(TYPES)})")
m["unsupported_claims"] = pd.to_numeric(m["unsupported_claims"], errors="coerce")
if m["unsupported_claims"].isna().any():
    sys.exit(f"Fill unsupported_claims (a number) in rows: {list(m.loc[m['unsupported_claims'].isna(), 'eval_id'])}")
m["actionable"] = m["actionable"].fillna("").str.strip().str.lower().isin(["yes", "y", "1", "true"])
owasp = m["named_owasp"].fillna("").str.upper().str.replace(" ", "").str.split(r"[;,/]")
m["owasp_set"] = owasp.apply(lambda xs: {x for x in xs if x})

att = m[m["truth"] != "normal"].copy()
att["type_ok"] = att["named_attack_type"] == att["truth"]
att["owasp_ok"] = att.apply(lambda r: bool(r["owasp_set"] & EXPECTED_OWASP[r["truth"]]), axis=1)
att["retrieval_hit"] = att["retrieval_hit"].astype(str).str.lower().eq("true")
fp = m[m["truth"] == "normal"]

print(f"\n=== RAG explanation evaluation ({len(m)} reports: {len(att)} attacks, {len(fp)} false positives) ===\n")
print(f"Attack alerts (n = {len(att)}):")
print(f"  correct attack type named      : {att['type_ok'].mean():.0%}  ({att['type_ok'].sum()}/{len(att)})")
print(f"  a correct OWASP category named : {att['owasp_ok'].mean():.0%}  ({att['owasp_ok'].sum()}/{len(att)})")
print(f"  right pattern passage retrieved: {att['retrieval_hit'].mean():.0%}  ({att['retrieval_hit'].sum()}/{len(att)})")
print(f"  reports with >= 1 unsupported claim: {(att['unsupported_claims'] > 0).mean():.0%}  "
      f"(mean {att['unsupported_claims'].mean():.2f} per report)")
print(f"  actionable recommendation      : {att['actionable'].mean():.0%}")

print("\n  By attack type:")
print(f"  {'type':<22} {'n':>3} {'type ok':>8} {'owasp ok':>9} {'retrieved':>10} {'unsupp.':>8}")
for t, g in att.groupby("truth"):
    print(f"  {t:<22} {len(g):>3} {g['type_ok'].mean():>8.0%} {g['owasp_ok'].mean():>9.0%} "
          f"{g['retrieval_hit'].mean():>10.0%} {g['unsupported_claims'].mean():>8.2f}")
print("\n  Confusions (truth -> named):")
for (t, n), g in att[~att["type_ok"]].groupby(["truth", "named_attack_type"]):
    print(f"    {t} -> {n}: {len(g)}")

if len(fp):
    print(f"\nFalse-positive alerts (n = {len(fp)}): what did the report call them?")
    for n, c in fp["named_attack_type"].value_counts().items():
        print(f"    {n}: {c}")
    print(f"  reports with >= 1 unsupported claim: {(fp['unsupported_claims'] > 0).mean():.0%}")
    nb = (fp["named_attack_type"] == "likely_benign").sum()
    print(f"  recognised as likely benign    : {nb}/{len(fp)}")
nb_att = (att["named_attack_type"] == "likely_benign").sum()
print(f"\nAttack alerts wrongly called likely benign: {nb_att}/{len(att)}")

m.drop(columns=["owasp_set"]).to_csv(D / "rag_eval_scored.csv", index=False, encoding="utf-8-sig")
print(f"\nSaved -> {D / 'rag_eval_scored.csv'}")
