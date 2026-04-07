"""
09_transitive_descriptive.py

Descriptive analysis of downstream_packages_transitive.csv — the raw output of
script 03d. Purpose: sanity-check the data and characterise the transitive
downstream population before building the exposure-check pipeline.

Mirrors the sanity checks done on exposure_cases.csv after script 04.

Key questions answered:
  1. Shape, nulls, version_role split
  2. Per-vulnerability breakdown (unique packages, row counts, depth distribution)
  3. Depth distribution overall and per upstream
  4. Package overlap across vulnerabilities
  5. Rows-per-package distribution (activity proxy)
  6. Top intermediate packages per upstream
  7. Rough exposure estimate using resolved_upstream_version vs last_vuln_version

Output:
  data/output/09_transitive_descriptive_<date>.txt     printed summary
"""

import os
import sys
from datetime import datetime

import pandas as pd

sys.path.insert(0, os.path.dirname(__file__))
from semver_utils import parse_version

# ── Paths ──────────────────────────────────────────────────────────────────────
base_dir   = os.path.join(os.path.dirname(__file__), "..")
input_path = os.path.join(base_dir, "data", "raw", "downstream_packages_transitive.csv")
output_dir = os.path.join(base_dir, "data", "output")
os.makedirs(output_dir, exist_ok=True)

date_str     = datetime.now().strftime("%Y-%m-%d")
output_path  = os.path.join(output_dir, f"09_transitive_descriptive_{date_str}.txt")

lines = []

def p(text=""):
    print(text)
    lines.append(str(text))

# ── Load ───────────────────────────────────────────────────────────────────────
p(f"Loading {input_path} ...")
df = pd.read_csv(input_path, parse_dates=["published_at", "disclosure_date"])
p(f"Loaded: {len(df):,} rows, {df.shape[1]} columns")
p()

# ── 1. Shape and nulls ─────────────────────────────────────────────────────────
p("=" * 70)
p("1. NULLS")
p("=" * 70)
null_counts = df.isnull().sum()
null_counts = null_counts[null_counts > 0]
if null_counts.empty:
    p("No nulls in any column.")
else:
    p(null_counts.to_string())
p()

# ── 2. Version role split ──────────────────────────────────────────────────────
p("=" * 70)
p("2. VERSION ROLE SPLIT")
p("=" * 70)
role_counts = df["version_role"].value_counts()
p(role_counts.to_string())
p()

pre = df[df["version_role"] == "pre_disclosure_latest"].copy()
post = df[df["version_role"] == "post_disclosure"].copy()
p(f"Pre-disclosure rows:  {len(pre):,}  (one per exposed package per vuln — this is the exposure population)")
p(f"Post-disclosure rows: {len(post):,}  (versions published after disclosure — used for safe release detection)")
p()

# ── 3. Per-vulnerability breakdown ────────────────────────────────────────────
p("=" * 70)
p("3. PER-VULNERABILITY BREAKDOWN")
p("=" * 70)
vuln_meta = (
    df[df["version_role"] == "pre_disclosure_latest"]
    .groupby(["vuln_id", "upstream_package"])
    .agg(
        unique_packages=("downstream_package", "nunique"),
        pre_rows=("downstream_package", "count"),
    )
    .reset_index()
)
post_counts = (
    df[df["version_role"] == "post_disclosure"]
    .groupby("vuln_id")
    .size()
    .rename("post_rows")
    .reset_index()
)
vuln_summary = vuln_meta.merge(post_counts, on="vuln_id", how="left")
vuln_summary["post_rows"] = vuln_summary["post_rows"].fillna(0).astype(int)
vuln_summary["post_per_pre"] = (vuln_summary["post_rows"] / vuln_summary["pre_rows"].replace(0, 1)).round(1)

p(vuln_summary.to_string(index=False))
p()

# ── 4. Depth distribution ──────────────────────────────────────────────────────
p("=" * 70)
p("4. DEPTH DISTRIBUTION (pre_disclosure_latest rows only)")
p("=" * 70)
depth_overall = pre["minimum_depth"].value_counts().sort_index()
p("Overall:")
for depth, n in depth_overall.items():
    pct = 100 * n / len(pre)
    p(f"  depth {depth}: {n:>8,}  ({pct:.1f}%)")
p()

p("By upstream package (unique packages per depth):")
depth_by_upstream = (
    pre.groupby(["upstream_package", "minimum_depth"])["downstream_package"]
    .nunique()
    .unstack(fill_value=0)
)
p(depth_by_upstream.to_string())
p()

# ── 5. Package overlap across vulnerabilities ─────────────────────────────────
p("=" * 70)
p("5. PACKAGE OVERLAP ACROSS VULNERABILITIES (pre_disclosure_latest)")
p("=" * 70)
vuln_count_per_pkg = (
    pre.groupby("downstream_package")["vuln_id"].nunique()
)
overlap = vuln_count_per_pkg.value_counts().sort_index()
p("# vulnerabilities a package appears in:")
for n_vulns, n_pkgs in overlap.items():
    pct = 100 * n_pkgs / len(vuln_count_per_pkg)
    p(f"  {n_vulns} vuln(s): {n_pkgs:>8,} packages  ({pct:.1f}%)")
p()

# ── 6. Rows-per-package distribution (activity proxy) ─────────────────────────
p("=" * 70)
p("6. ROWS-PER-PACKAGE (post_disclosure) — activity proxy")
p("=" * 70)
post_per_pkg = post.groupby(["downstream_package", "vuln_id"]).size()
p(f"Across all (package, vuln) pairs that have post-disclosure rows:")
p(post_per_pkg.describe().round(1).to_string())
p()

rpp_by_upstream = (
    post.groupby(["upstream_package", "downstream_package"])
    .size()
    .groupby(level="upstream_package")
    .agg(["mean", "median"])
    .round(1)
)
p("Mean/median post-disclosure rows per package (by upstream):")
p(rpp_by_upstream.to_string())
p()

# ── 7. Top intermediate packages ──────────────────────────────────────────────
p("=" * 70)
p("7. TOP INTERMEDIATE PACKAGES (pre_disclosure_latest)")
p("=" * 70)
for upstream in sorted(pre["upstream_package"].unique()):
    sub = pre[pre["upstream_package"] == upstream]
    top = (
        sub["intermediate_package"]
        .value_counts()
        .head(10)
    )
    total_pkgs = sub["downstream_package"].nunique()
    p(f"{upstream} ({total_pkgs:,} unique packages — top 10 intermediates):")
    for name, cnt in top.items():
        pct = 100 * cnt / len(sub)
        p(f"  {name:<45} {cnt:>7,}  ({pct:.1f}%)")
    p()

# ── 8. Rough exposure estimate ─────────────────────────────────────────────────
p("=" * 70)
p("8. ROUGH EXPOSURE ESTIMATE (pre_disclosure_latest)")
p("=" * 70)
p("Comparing resolved_upstream_version vs last_vuln_version and fixed_version.")
p("'Likely exposed' = resolved version is <= last_vuln_version (in the vulnerable range).")
p("'Already safe'   = resolved version is >= fixed_version.")
p("'Indeterminate'  = resolved version is between the two (gap cases) or parse failure.")
p()

def classify_exposure(row):
    try:
        rv  = parse_version(str(row["resolved_upstream_version"]))
        lv  = parse_version(str(row["last_vuln_version"]))
        fv  = parse_version(str(row["fixed_version"]))
        if rv <= lv:
            return "likely_exposed"
        elif rv >= fv:
            return "already_safe"
        else:
            return "indeterminate"
    except Exception:
        return "parse_error"

pre["exposure_class"] = pre.apply(classify_exposure, axis=1)

exposure_summary = (
    pre.groupby(["vuln_id", "upstream_package", "exposure_class"])
    .size()
    .unstack(fill_value=0)
)
p(exposure_summary.to_string())
p()

overall_exp = pre["exposure_class"].value_counts()
p("Overall:")
p(overall_exp.to_string())
p()

likely_exposed_pct = 100 * overall_exp.get("likely_exposed", 0) / len(pre)
p(f"Likely exposed: {overall_exp.get('likely_exposed', 0):,} / {len(pre):,}  ({likely_exposed_pct:.1f}%)")
p("Note: this is a BigQuery snapshot-based estimate using resolved versions, not the")
p("      declared constraint check that script 04 will perform. Use as rough guidance only.")
p()

# ── Save output ────────────────────────────────────────────────────────────────
with open(output_path, "w", encoding="utf-8") as f:
    f.write("\n".join(lines))

print(f"\nOutput saved: {output_path}")
