"""
09b_transitive_dormancy_check.py

Dormancy check on downstream_packages_transitive.csv by depth level.

Purpose: verify that depth 4-10 packages are mostly dormant post-disclosure,
confirming that BigQuery snapshot timing is adequate for those cases in the
hybrid safe release detection approach.

Metric: post-disclosure rows per pre-disclosure package, grouped by depth.
A ratio near 0 means packages at that depth are not publishing after disclosure
(right-censored regardless of timing method). A high ratio means active publishing.

Output: terminal summary + data/output/09b_transitive_dormancy_2026-04-02.txt
"""

import os
import sys
from datetime import datetime

import pandas as pd

base_dir   = os.path.join(os.path.dirname(__file__), "..")
input_path = os.path.join(base_dir, "data", "raw", "downstream_packages_transitive.csv")
output_dir = os.path.join(base_dir, "data", "output")
os.makedirs(output_dir, exist_ok=True)

date_str    = datetime.now().strftime("%Y-%m-%d")
output_path = os.path.join(output_dir, f"09b_transitive_dormancy_{date_str}.txt")

lines = []
def p(text=""):
    print(text)
    lines.append(str(text))

p("Loading data ...")
df = pd.read_csv(input_path)
p(f"Loaded: {len(df):,} rows")
p()

pre  = df[df["version_role"] == "pre_disclosure_latest"]
post = df[df["version_role"] == "post_disclosure"]

# ── Post/pre ratio by depth ────────────────────────────────────────────────────
pre_by_depth  = pre.groupby("minimum_depth").size().rename("pre_rows")
post_by_depth = post.groupby("minimum_depth").size().rename("post_rows")

depth = pd.concat([pre_by_depth, post_by_depth], axis=1).fillna(0).astype(int)
depth["post_per_pre"] = (depth["post_rows"] / depth["pre_rows"]).round(2)

p("=" * 60)
p("POST-DISCLOSURE ROWS PER PRE-DISCLOSURE PACKAGE, BY DEPTH")
p("=" * 60)
p(f"{'Depth':<8} {'Pre rows':>12} {'Post rows':>12} {'Ratio':>8}")
p("-" * 44)
for d, row in depth.iterrows():
    p(f"{d:<8} {row['pre_rows']:>12,} {row['post_rows']:>12,} {row['post_per_pre']:>8.2f}")
p()

# ── Fraction of packages with zero post-disclosure rows, by depth ──────────────
p("=" * 60)
p("PACKAGES WITH ZERO POST-DISCLOSURE ROWS, BY DEPTH")
p("(these are definitively right-censored regardless of timing method)")
p("=" * 60)

pre_pkgs  = pre.groupby("minimum_depth")["downstream_package"].apply(set)
post_pkgs = post.groupby("minimum_depth")["downstream_package"].apply(set)

p(f"{'Depth':<8} {'Total pkgs':>12} {'Zero post':>12} {'% dormant':>10}")
p("-" * 46)
for d in sorted(pre_pkgs.index):
    total  = len(pre_pkgs[d])
    active = len(post_pkgs[d]) if d in post_pkgs.index else 0
    dormant = total - active
    pct = 100 * dormant / total
    p(f"{d:<8} {total:>12,} {dormant:>12,} {pct:>9.1f}%")
p()

# ── Summary ────────────────────────────────────────────────────────────────────
p("=" * 60)
p("SUMMARY")
p("=" * 60)
depth2_3_pre  = depth.loc[depth.index.isin([2, 3]), "pre_rows"].sum()
depth4plus_pre = depth.loc[~depth.index.isin([2, 3]), "pre_rows"].sum()
depth2_3_ratio  = depth.loc[depth.index.isin([2, 3]), "post_per_pre"].mean().round(2)
depth4plus_ratio = depth.loc[~depth.index.isin([2, 3]), "post_per_pre"].mean().round(2)

p(f"Depth 2-3:  {depth2_3_pre:>8,} pre-disclosure packages, avg post/pre ratio = {depth2_3_ratio}")
p(f"Depth 4-10: {depth4plus_pre:>8,} pre-disclosure packages, avg post/pre ratio = {depth4plus_ratio}")

with open(output_path, "w", encoding="utf-8") as f:
    f.write("\n".join(lines))
print(f"\nOutput saved: {output_path}")
