"""
08_maintainer_diagnostic.py

Diagnostic script: extract maintainer information from cached packuments
for all packages in primary_clean.csv. Summarises the maintainer distribution
to inform the design decision for maintainer-level clustering in the Cox model.

Output: terminal summary + data/output/08_maintainer_distribution.csv
        (one row per package: downstream_package, n_maintainers, maintainers list,
         first_maintainer, is_org_scoped)

No model changes. Read-only.
"""

import os
import sys
import json

import pandas as pd

sys.path.insert(0, os.path.dirname(__file__))
import cache

# ── Paths ──────────────────────────────────────────────────────────────────────
base_dir   = os.path.join(os.path.dirname(__file__), "..")
input_path = os.path.join(base_dir, "data", "processed", "primary_clean.csv")
output_dir = os.path.join(base_dir, "data", "output")
os.makedirs(output_dir, exist_ok=True)
output_path = os.path.join(output_dir, "08_maintainer_distribution.csv")

# ── Load primary_clean ─────────────────────────────────────────────────────────
print("Loading primary_clean.csv ...", flush=True)
df = pd.read_csv(input_path)
packages = df["downstream_package"].unique()
print(f"  {len(df):,} rows  |  {len(packages):,} unique downstream packages", flush=True)

# ── Extract maintainers from packument cache ───────────────────────────────────
print("\nReading packument cache ...", flush=True)

rows = []
n_missing = 0
n_no_maintainers = 0

for pkg in packages:
    packument = cache.get("npm_registry", pkg)

    if packument is None:
        n_missing += 1
        rows.append({
            "downstream_package": pkg,
            "n_maintainers":      None,
            "maintainers":        None,
            "first_maintainer":   None,
            "is_org_scoped":      pkg.startswith("@"),
            "cache_status":       "missing",
        })
        continue

    maintainers_raw = packument.get("maintainers", [])

    if not maintainers_raw:
        n_no_maintainers += 1
        rows.append({
            "downstream_package": pkg,
            "n_maintainers":      0,
            "maintainers":        "",
            "first_maintainer":   None,
            "is_org_scoped":      pkg.startswith("@"),
            "cache_status":       "no_maintainers",
        })
        continue

    # Extract names — maintainers can be a list of dicts {"name": ..., "email": ...}
    # or occasionally just strings
    names = []
    for m in maintainers_raw:
        if isinstance(m, dict):
            name = m.get("name") or m.get("username") or ""
        else:
            name = str(m)
        if name:
            names.append(name.strip())

    rows.append({
        "downstream_package": pkg,
        "n_maintainers":      len(names),
        "maintainers":        "|".join(names),
        "first_maintainer":   names[0] if names else None,
        "is_org_scoped":      pkg.startswith("@"),
        "cache_status":       "ok",
    })

maint_df = pd.DataFrame(rows)
maint_df.to_csv(output_path, index=False)
print(f"  Saved: {output_path}", flush=True)

# ── Summary ────────────────────────────────────────────────────────────────────
ok = maint_df[maint_df["cache_status"] == "ok"]

print("\n" + "=" * 60)
print("MAINTAINER DIAGNOSTIC SUMMARY")
print("=" * 60)

print(f"\nCoverage")
print(f"  Packages with packument (ok):        {len(ok):>8,}  ({100*len(ok)/len(packages):.1f}%)")
print(f"  Missing from cache:                  {n_missing:>8,}")
print(f"  Packument present but no maintainers:{n_no_maintainers:>8,}")

# Maintainers per package distribution
print(f"\nMaintainers per package")
bins = ok["n_maintainers"]
for label, cond in [
    ("0",    bins == 0),
    ("1",    bins == 1),
    ("2",    bins == 2),
    ("3-5",  (bins >= 3) & (bins <= 5)),
    ("6-10", (bins >= 6) & (bins <= 10)),
    ("11+",  bins >= 11),
]:
    n = int(cond.sum())
    print(f"  {label:<6}  {n:>8,}  ({100*n/len(ok):.1f}%)")

solo = int((bins == 1).sum())
multi = int((bins > 1).sum())
print(f"\n  Solo-maintained (n=1):  {solo:>8,}  ({100*solo/len(ok):.1f}%)")
print(f"  Multi-maintained (n>1): {multi:>8,}  ({100*multi/len(ok):.1f}%)")

# Unique maintainers
all_names = []
for names_str in ok["maintainers"].dropna():
    all_names.extend(names_str.split("|"))
unique_maintainers = set(all_names)
print(f"\nUnique maintainer names:  {len(unique_maintainers):>8,}")
print(f"Unique packages (ok):     {len(ok):>8,}")
print(f"Packages per maintainer:  {len(ok)/len(unique_maintainers):.2f}  (mean)")

# Top maintainers by package count
from collections import Counter
maintainer_counts = Counter(all_names)
top_n = 20
print(f"\nTop {top_n} maintainers by package count in primary_clean:")
print(f"  {'maintainer':<30} {'packages':>10}  {'% of dataset':>14}")
print(f"  {'-'*30} {'-'*10}  {'-'*14}")
for name, count in maintainer_counts.most_common(top_n):
    pct = 100 * count / len(ok)
    print(f"  {name:<30} {count:>10,}  {pct:>13.1f}%")

# Org-scoped packages
n_org = int(maint_df["is_org_scoped"].sum())
print(f"\nOrg-scoped packages (@org/pkg):  {n_org:>8,}  ({100*n_org/len(packages):.1f}%)")

# Cluster size distribution if we used first_maintainer
print(f"\nIf cluster_col = first_maintainer:")
first_maint_counts = ok["first_maintainer"].value_counts()
print(f"  Unique clusters (maintainers):   {len(first_maint_counts):>8,}")
print(f"  Mean packages per cluster:       {first_maint_counts.mean():>8.2f}")
print(f"  Median packages per cluster:     {first_maint_counts.median():>8.1f}")
print(f"  Max packages per cluster:        {int(first_maint_counts.max()):>8,}")
size_bins = [
    ("1",    first_maint_counts == 1),
    ("2-5",  (first_maint_counts >= 2) & (first_maint_counts <= 5)),
    ("6-20", (first_maint_counts >= 6) & (first_maint_counts <= 20)),
    ("21+",  first_maint_counts >= 21),
]
print(f"  Cluster size distribution:")
for label, cond in size_bins:
    n = int(cond.sum())
    print(f"    {label:<6}  {n:>6,} clusters  ({100*n/len(first_maint_counts):.1f}%)")

# Rows in primary_clean covered by maintainer info
merged = df.merge(
    maint_df[maint_df["cache_status"] == "ok"][["downstream_package", "first_maintainer"]],
    on="downstream_package",
    how="left"
)
covered = int(merged["first_maintainer"].notna().sum())
print(f"\nRows in primary_clean with maintainer_id: {covered:>8,}  ({100*covered/len(df):.1f}%)")

print("\nDone.", flush=True)
