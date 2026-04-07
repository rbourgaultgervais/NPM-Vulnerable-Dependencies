"""
08b_multi_maintainer_analysis.py

Deep-dive into multi-maintainer packages in primary_clean.csv.
Joins 08_maintainer_distribution.csv with primary_clean to examine:
  1. Event rates by number of maintainers (solo vs. multi, by bucket)
  2. Org-scoped vs. non-org-scoped event rates
  3. Full cluster size distribution + large clusters (above 99th percentile of
     cluster sizes, computed from the data — no hardcoded threshold)
  4. Co-maintainer groups — packages that share the same set of maintainers

Read-only. No model changes.
Output: terminal summary + data/output/08b_large_clusters.csv
"""

import os
import sys
from collections import Counter, defaultdict

import pandas as pd

base_dir    = os.path.join(os.path.dirname(__file__), "..")
clean_path  = os.path.join(base_dir, "data", "processed", "primary_clean.csv")
maint_path  = os.path.join(base_dir, "data", "output", "08_maintainer_distribution.csv")
output_dir  = os.path.join(base_dir, "data", "output")
out_clusters = os.path.join(output_dir, "08b_large_clusters.csv")

# ── Load data ──────────────────────────────────────────────────────────────────
print("Loading data ...", flush=True)
df    = pd.read_csv(clean_path)
maint = pd.read_csv(maint_path)

# Keep only packages with valid maintainer data
maint_ok = maint[maint["cache_status"] == "ok"].copy()

# Join maintainer info into primary_clean
merged = df.merge(
    maint_ok[["downstream_package", "n_maintainers", "maintainers",
               "first_maintainer", "is_org_scoped"]],
    on="downstream_package",
    how="left"
)
print(f"  primary_clean rows:    {len(df):>8,}", flush=True)
print(f"  Rows with maint data:  {int(merged['n_maintainers'].notna().sum()):>8,}  "
      f"({100*merged['n_maintainers'].notna().mean():.1f}%)", flush=True)

# ── 1. Event rates by n_maintainers bucket ────────────────────────────────────
print("\n" + "=" * 65)
print("1. EVENT RATES BY NUMBER OF MAINTAINERS")
print("=" * 65)

def event_rate(sub):
    n      = len(sub)
    events = int(sub["event"].sum())
    return n, events, 100 * events / n if n > 0 else 0

buckets = [
    ("0 (no maintainer listed)", merged["n_maintainers"] == 0),
    ("1 (solo)",                 merged["n_maintainers"] == 1),
    ("2",                        merged["n_maintainers"] == 2),
    ("3-5",                     (merged["n_maintainers"] >= 3) & (merged["n_maintainers"] <= 5)),
    ("6-10",                    (merged["n_maintainers"] >= 6) & (merged["n_maintainers"] <= 10)),
    ("11+",                      merged["n_maintainers"] >= 11),
    ("missing (no packument)",   merged["n_maintainers"].isna()),
]

print(f"  {'bucket':<28} {'rows':>8} {'events':>8} {'event_rate':>12}")
print(f"  {'-'*28} {'-'*8} {'-'*8} {'-'*12}")
for label, mask in buckets:
    sub = merged[mask]
    n, ev, rate = event_rate(sub)
    print(f"  {label:<28} {n:>8,} {ev:>8,} {rate:>11.1f}%")

# Solo vs multi summary
solo  = merged[merged["n_maintainers"] == 1]
multi = merged[merged["n_maintainers"] >  1]
n_s, ev_s, rate_s = event_rate(solo)
n_m, ev_m, rate_m = event_rate(multi)
print(f"\n  Solo  (n=1):   {n_s:>8,} rows  {ev_s:>6,} events  {rate_s:.1f}%")
print(f"  Multi (n>1):   {n_m:>8,} rows  {ev_m:>6,} events  {rate_m:.1f}%")

# ── 2. Org-scoped vs non-org-scoped ───────────────────────────────────────────
print("\n" + "=" * 65)
print("2. ORG-SCOPED VS NON-ORG-SCOPED EVENT RATES")
print("=" * 65)

org     = merged[merged["is_org_scoped"] == True]
non_org = merged[merged["is_org_scoped"] == False]
n_o,  ev_o,  rate_o  = event_rate(org)
n_no, ev_no, rate_no = event_rate(non_org)
print(f"  {'type':<28} {'rows':>8} {'events':>8} {'event_rate':>12}")
print(f"  {'-'*28} {'-'*8} {'-'*8} {'-'*12}")
print(f"  {'Org-scoped (@org/pkg)':<28} {n_o:>8,} {ev_o:>8,} {rate_o:>11.1f}%")
print(f"  {'Non-org-scoped':<28} {n_no:>8,} {ev_no:>8,} {rate_no:>11.1f}%")

# Org-scoped by maintainer count
print(f"\n  Org-scoped breakdown by n_maintainers:")
for label, mask in buckets[:6]:
    sub = org[mask[org.index]]
    if len(sub) == 0:
        continue
    n, ev, rate = event_rate(sub)
    print(f"    {label:<28} {n:>7,} rows  {rate:.1f}% event rate")

# ── 3. Full cluster size distribution + large clusters (99th percentile) ───────
print("\n" + "=" * 65)
print("3. CLUSTER SIZE DISTRIBUTION + LARGE CLUSTERS")
print("=" * 65)

first_maint_counts = maint_ok["first_maintainer"].value_counts()

# Full frequency table
print(f"\n  Full cluster size distribution (packages per first_maintainer):")
print(f"  {'size':>6}  {'clusters':>10}  {'% of clusters':>15}")
print(f"  {'-'*6}  {'-'*10}  {'-'*15}")
size_freq = first_maint_counts.value_counts().sort_index()
total_clusters = len(first_maint_counts)
cumulative = 0
for size, count in size_freq.items():
    cumulative += count
    pct = 100 * count / total_clusters
    cum_pct = 100 * cumulative / total_clusters
    print(f"  {size:>6}  {count:>10,}  {pct:>14.1f}%  (cumulative: {cum_pct:.1f}%)")
    if size >= 30 and cumulative / total_clusters >= 0.999:
        remaining = total_clusters - cumulative
        if remaining > 0:
            print(f"  {'...':>6}  {remaining:>10,}  (remaining clusters above this size)")
        break

# 99th percentile threshold — data-driven, no hardcoded value
p99 = int(first_maint_counts.quantile(0.99))
large_cluster_names = first_maint_counts[first_maint_counts > p99].index.tolist()

print(f"\n  99th percentile of cluster sizes: {p99} packages")
print(f"  Threshold for 'large cluster': > {p99} packages")
print(f"  {len(large_cluster_names)} maintainers above this threshold\n")
print(f"  {'maintainer':<28} {'pkgs':>6} {'rows':>8} {'events':>8} {'rate':>8}  org?  sample packages")
print(f"  {'-'*28} {'-'*6} {'-'*8} {'-'*8} {'-'*8}  ----  ---------------")

cluster_rows = []
for mname in sorted(large_cluster_names, key=lambda x: -first_maint_counts[x]):
    pkg_list  = maint_ok[maint_ok["first_maintainer"] == mname]["downstream_package"].tolist()
    n_pkgs    = len(pkg_list)
    sub       = merged[merged["first_maintainer"] == mname]
    n, ev, rate = event_rate(sub)
    n_org     = int(merged[merged["first_maintainer"] == mname]["is_org_scoped"].sum())
    org_flag  = f"{100*n_org/n_pkgs:.0f}%" if n_pkgs > 0 else "-"
    samples   = ", ".join(pkg_list[:4])
    if len(pkg_list) > 4:
        samples += f" ... (+{len(pkg_list)-4})"
    print(f"  {mname:<28} {n_pkgs:>6,} {n:>8,} {ev:>8,} {rate:>7.1f}%  {org_flag:<5} {samples}")

    cluster_rows.append({
        "first_maintainer": mname,
        "n_packages":       n_pkgs,
        "n_rows":           n,
        "n_events":         ev,
        "event_rate_pct":   round(rate, 2),
        "pct_org_scoped":   round(100*n_org/n_pkgs, 1) if n_pkgs > 0 else None,
        "sample_packages":  "|".join(pkg_list[:10]),
    })

pd.DataFrame(cluster_rows).to_csv(out_clusters, index=False)
print(f"\n  Saved: {out_clusters}", flush=True)

# ── 4. Co-maintainer groups ────────────────────────────────────────────────────
print("\n" + "=" * 65)
print("4. CO-MAINTAINER GROUPS (packages sharing the same maintainer set)")
print("=" * 65)
print("  (top 15 groups by package count)\n")

# Build a sorted frozenset of maintainer names per package as group key
maint_ok2 = maint_ok[maint_ok["n_maintainers"] > 1].copy()
maint_ok2["maint_set"] = maint_ok2["maintainers"].apply(
    lambda s: frozenset(s.split("|")) if isinstance(s, str) else frozenset()
)
group_counts = Counter(maint_ok2["maint_set"])

print(f"  {'group maintainers (truncated)':<45} {'pkgs':>6} {'event_rate':>12}")
print(f"  {'-'*45} {'-'*6} {'-'*12}")
for maint_set, count in group_counts.most_common(15):
    pkg_list_group = maint_ok2[maint_ok2["maint_set"] == maint_set]["downstream_package"].tolist()
    sub  = merged[merged["downstream_package"].isin(pkg_list_group)]
    n, ev, rate = event_rate(sub)
    maint_str = ", ".join(sorted(maint_set))
    if len(maint_str) > 44:
        maint_str = maint_str[:41] + "..."
    print(f"  {maint_str:<45} {count:>6,} {rate:>11.1f}%")

print("\nDone.", flush=True)
