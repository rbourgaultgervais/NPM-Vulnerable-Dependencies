"""
08c_maintainer_activity_check.py

Checks whether the multi-maintainer remediation advantage is explained by
higher activity, or whether it persists after controlling for activity.

Two checks:
  1. Activity distribution by maintainer count bucket
     — if multi-maintainer packages are simply more active, days_since_last_pre_release
       will be lower across the board
  2. Event rates by maintainer count WITHIN activity windows
     — if the multi-maintainer advantage disappears when activity is held constant,
       n_maintainers is redundant with the activity variable
     — if it persists, n_maintainers is an independent predictor

Read-only. No model changes.
"""

import os
import sys

import pandas as pd
import numpy as np

base_dir   = os.path.join(os.path.dirname(__file__), "..")
clean_path = os.path.join(base_dir, "data", "processed", "primary_clean.csv")
maint_path = os.path.join(base_dir, "data", "output", "08_maintainer_distribution.csv")

# ── Load and join ──────────────────────────────────────────────────────────────
print("Loading data ...", flush=True)
df    = pd.read_csv(clean_path)
maint = pd.read_csv(maint_path)

maint_ok = maint[maint["cache_status"] == "ok"][["downstream_package", "n_maintainers"]].copy()
merged   = df.merge(maint_ok, on="downstream_package", how="left")

# Bucket maintainer count
def maint_bucket(n):
    if pd.isna(n):   return "missing"
    if n == 1:       return "1 (solo)"
    if n == 2:       return "2"
    if n <= 5:       return "3-5"
    if n <= 10:      return "6-10"
    return           "11+"

merged["maint_bucket"] = merged["n_maintainers"].apply(maint_bucket)
bucket_order = ["1 (solo)", "2", "3-5", "6-10", "11+"]

# ── 1. Activity distribution by maintainer count ───────────────────────────────
print("\n" + "=" * 65)
print("1. ACTIVITY (days_since_last_pre_release) BY MAINTAINER COUNT")
print("   Lower = more recently active")
print("=" * 65)

print(f"\n  {'bucket':<12} {'n_rows':>8} {'mean':>8} {'median':>8} {'p25':>8} {'p75':>8} {'% active<=90d':>15}")
print(f"  {'-'*12} {'-'*8} {'-'*8} {'-'*8} {'-'*8} {'-'*8} {'-'*15}")

for bucket in bucket_order:
    sub  = merged[merged["maint_bucket"] == bucket]["days_since_last_pre_release"].dropna()
    if len(sub) == 0:
        continue
    pct_active = 100 * (sub <= 90).mean()
    print(f"  {bucket:<12} {len(sub):>8,} {sub.mean():>8.0f} {sub.median():>8.0f} "
          f"{sub.quantile(0.25):>8.0f} {sub.quantile(0.75):>8.0f} {pct_active:>14.1f}%")

# ── 2. Event rates within activity windows ────────────────────────────────────
print("\n" + "=" * 65)
print("2. EVENT RATES BY MAINTAINER COUNT WITHIN ACTIVITY WINDOWS")
print("   If multi-maintainer advantage disappears here, activity explains it.")
print("   If it persists, n_maintainers is an independent predictor.")
print("=" * 65)

activity_windows = [
    ("active <=30d",  merged["days_since_last_pre_release"] <= 30),
    ("active <=90d",  merged["days_since_last_pre_release"] <= 90),
    ("active <=365d", merged["days_since_last_pre_release"] <= 365),
    ("active <=730d", merged["days_since_last_pre_release"] <= 730),
    ("dormant >730d", merged["days_since_last_pre_release"] >  730),
    ("all",           pd.Series([True] * len(merged), index=merged.index)),
]

for window_label, window_mask in activity_windows:
    window_df = merged[window_mask]
    print(f"\n  {window_label}  (n={len(window_df):,})")
    print(f"  {'bucket':<12} {'rows':>8} {'events':>8} {'event_rate':>12}")
    print(f"  {'-'*12} {'-'*8} {'-'*8} {'-'*12}")
    for bucket in bucket_order:
        sub = window_df[window_df["maint_bucket"] == bucket]
        if len(sub) == 0:
            continue
        n   = len(sub)
        ev  = int(sub["event"].sum())
        rate = 100 * ev / n
        print(f"  {bucket:<12} {n:>8,} {ev:>8,} {rate:>11.1f}%")

# ── 3. Correlation between n_maintainers and activity ─────────────────────────
print("\n" + "=" * 65)
print("3. CORRELATION: n_maintainers vs days_since_last_pre_release")
print("=" * 65)

valid = merged[merged["n_maintainers"].notna() & merged["days_since_last_pre_release"].notna()]
pearson  = valid["n_maintainers"].corr(valid["days_since_last_pre_release"])
spearman = valid["n_maintainers"].corr(valid["days_since_last_pre_release"], method="spearman")
print(f"\n  Pearson r:   {pearson:.4f}")
print(f"  Spearman r:  {spearman:.4f}")
print(f"  (negative = more maintainers associated with more recent activity)")

print("\nDone.", flush=True)
