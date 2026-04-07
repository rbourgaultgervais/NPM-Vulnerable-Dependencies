"""
13b_transitive_compat_gradient.py

Checks whether the steeper transitive activity gradient is driven by:
  (A) selection bias — transitive dataset skews more active, OR
  (B) passive pathway — semver_compatible_transitive=1 boosts active packages

Method: compute the activity gradient restricted to semver_compatible_transitive=0
cases only. The passive pathway cannot operate here. If the gradient still exceeds
the direct study's, the difference is selection. If it matches direct, the passive
pathway explains the gap.

Compares three gradients side by side:
  1. Direct study (primary_clean)
  2. Transitive — all cases
  3. Transitive — semver_compatible_transitive=0 only (passive pathway excluded)
"""

import os
import pandas as pd
from lifelines import KaplanMeierFitter
from datetime import datetime

def ts():
    return datetime.now().strftime("%H:%M:%S")

base_dir = os.path.join(os.path.dirname(__file__), "..")

print(f"[{ts()}] Loading data ...", flush=True)
trans = pd.read_csv(os.path.join(base_dir, "data", "processed", "transitive_cases.csv"))
trans = trans[trans["is_practice_package"] == 0].dropna(subset=[
    "survival_time_days", "event", "days_since_last_pre_release",
    "semver_compatible_transitive"
])

direct = pd.read_csv(os.path.join(base_dir, "data", "processed", "primary_clean.csv"))

print(f"[{ts()}] Transitive: {len(trans):,} rows | Direct: {len(direct):,} rows", flush=True)
print(flush=True)

cutoffs = [30, 90, 180, 365, 730, None]
labels  = ["≤ 30d", "≤ 90d", "≤ 180d", "≤ 365d", "≤ 730d", "Full"]

def gradient(df, activity_col="days_since_last_pre_release"):
    rows = []
    for cutoff, label in zip(cutoffs, labels):
        sub = df if cutoff is None else df[df[activity_col] <= cutoff]
        n    = len(sub)
        ev_n = int(sub["event"].sum())
        rate = 100 * ev_n / n if n > 0 else 0
        kmf  = KaplanMeierFitter()
        kmf.fit(sub["survival_time_days"], event_observed=sub["event"])
        tl = kmf.timeline; sf = kmf.survival_function_.iloc[:, 0]
        s365 = float(sf[tl <= 365].iloc[-1]) if any(tl <= 365) else None
        rows.append({"label": label, "n": n, "events": ev_n, "rate": rate, "s365": s365})
    return rows

print(f"Computing gradients ...", flush=True)
g_direct   = gradient(direct)
g_trans    = gradient(trans)
g_trans_0  = gradient(trans[trans["semver_compatible_transitive"] == 0])
g_trans_1  = gradient(trans[trans["semver_compatible_transitive"] == 1])

# ── Print comparison table ─────────────────────────────────────────────────────

header = (
    f"\n{'Activity':>8} │ "
    f"{'Direct':>14} │ "
    f"{'Trans (all)':>14} │ "
    f"{'Trans compat=0':>16} │ "
    f"{'Trans compat=1':>16}"
)
divider = "─" * len(header)

print("=" * 80)
print("ACTIVITY GRADIENT: DIRECT vs. TRANSITIVE (ALL / COMPAT=0 / COMPAT=1)")
print("=" * 80)
print(f"\n  rate = event rate   s365 = S(365d)\n")
print(f"  {'Window':<8}  {'Direct':>14}  {'Trans all':>14}  {'Trans c=0':>14}  {'Trans c=1':>14}")
print(f"  {'':─<8}  {'':─<14}  {'':─<14}  {'':─<14}  {'':─<14}")

for d, ta, t0, t1 in zip(g_direct, g_trans, g_trans_0, g_trans_1):
    def fmt(row):
        r = f"{row['rate']:.1f}%"
        s = f"{row['s365']:.3f}" if row['s365'] else "N/A"
        return f"{r:>6} / {s:>5}"
    print(f"  {d['label']:<8}  {fmt(d):>14}  {fmt(ta):>14}  {fmt(t0):>14}  {fmt(t1):>14}")

print()
print("=" * 80)
print("INTERPRETATION")
print("=" * 80)

# Compare compat=0 transitive gradient vs direct at each cutoff
print(f"\n  Gap between transitive compat=0 and direct (positive = transitive still higher):")
print(f"  {'Window':<8}  {'Direct rate':>12}  {'Trans c=0 rate':>15}  {'Gap':>8}  {'Verdict':>20}")
print(f"  {'':─<8}  {'':─<12}  {'':─<15}  {'':─<8}  {'':─<20}")

for d, t0 in zip(g_direct, g_trans_0):
    gap = t0["rate"] - d["rate"]
    verdict = "selection residual" if gap > 2 else "matches direct"
    print(f"  {d['label']:<8}  {d['rate']:>11.1f}%  {t0['rate']:>14.1f}%  {gap:>+7.1f}%  {verdict:>20}")

print()
print("  If Trans compat=0 ≈ Direct → steeper overall gradient explained by passive pathway")
print("  If Trans compat=0 > Direct → residual selection bias in transitive dataset")
print()
