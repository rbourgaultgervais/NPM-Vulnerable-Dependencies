"""
07b_figures.py

Kaplan-Meier visualizations for paper Figures 1 and 2.

Figure 1: KM survival curves stratified by vulnerability (8 curves, one per GHSA ID).
Figure 2: KM survival curves stratified by pre-disclosure activity level (5 distinct
          non-overlapping bins of days_since_last_pre_release).

Outputs written to data/output/ with date-stamped filenames:
    data/output/07b_fig1_km_by_vuln_YYYY-MM-DD.png
    data/output/07b_fig2_km_by_activity_YYYY-MM-DD.png
"""

import os
import sys
from datetime import date

import pandas as pd
import matplotlib
matplotlib.use("Agg")          # non-interactive backend — safe on Windows/headless
import matplotlib.pyplot as plt
from lifelines import KaplanMeierFitter

# ── Paths ──────────────────────────────────────────────────────────────────────
base_dir   = os.path.join(os.path.dirname(__file__), "..")
input_path = os.path.join(base_dir, "data", "processed", "primary_clean.csv")
output_dir = os.path.join(base_dir, "data", "output")
today      = date.today().isoformat()

# ── Load ───────────────────────────────────────────────────────────────────────
print(f"Loading {input_path} ...", flush=True)
df = pd.read_csv(input_path)
print(f"  {len(df):,} rows, {int(df['event'].sum()):,} events", flush=True)

# ── Figure 1: KM by vulnerability ─────────────────────────────────────────────
# Short labels for the legend: "package (fix_lag d)" to aid interpretation.
VULN_META = {
    "GHSA-4w2v-q235-vp99": ("axios",      "fix lag 0d"),
    "GHSA-8hfj-j24r-96c4": ("moment",     "fix lag 0d"),
    "GHSA-c2qf-rxjj-qqgw": ("semver",     "fix lag 19d"),
    "GHSA-cf4h-3jhx-xvhq": ("underscore", "fix lag 0d"),
    "GHSA-cph5-m8f7-6c5x": ("axios",      "fix lag 3d"),
    "GHSA-vh95-rmgr-6w4m": ("minimist",   "fix lag 0d"),
    "GHSA-wc69-rhjr-hc9g": ("moment",     "fix lag 0d"),
    "GHSA-xvch-5gv4-984h": ("minimist",   "fix lag 344d"),
}

fig1, ax1 = plt.subplots(figsize=(8.5, 5.5))
colors = plt.cm.tab10.colors

for i, (vid, grp) in enumerate(sorted(df.groupby("vuln_id"))):
    pkg, lag = VULN_META.get(vid, (vid, ""))
    n      = len(grp)
    events = int(grp["event"].sum())
    label  = f"{pkg} / {vid[-4:]} ({100*events/n:.0f}% evt, {lag})"
    kmf = KaplanMeierFitter()
    kmf.fit(grp["survival_time_days"], event_observed=grp["event"], label=label)
    kmf.plot_survival_function(ax=ax1, ci_show=False, color=colors[i % 10], linewidth=1.5)

ax1.axvline(365, color="grey", linestyle="--", linewidth=0.9, alpha=0.6, label="1-year mark")
ax1.set_xlabel("Days since disclosure", fontsize=11)
ax1.set_ylabel("S(t)  —  probability of remaining unremediated", fontsize=11)
ax1.set_title("Figure 1.  KM survival curves by vulnerability (primary_clean, n = 174,438)", fontsize=11)
ax1.set_xlim(0, None)
ax1.set_ylim(0.78, 1.005)
ax1.legend(fontsize=7.5, loc="lower left")
ax1.grid(True, alpha=0.25)
fig1.tight_layout()

out1 = os.path.join(output_dir, f"07b_fig1_km_by_vuln_{today}.png")
fig1.savefig(out1, dpi=150, bbox_inches="tight")
print(f"Saved: {out1}", flush=True)
plt.close(fig1)

# ── Figure 2: KM by activity level ────────────────────────────────────────────
# Distinct non-overlapping bins of days_since_last_pre_release.
# Each package appears in exactly one group.
# Ordered from most active (green) to most dormant (red).
BINS = [
    (0,    30,   "≤ 30 d  (very active)"),
    (31,   90,   "31–90 d"),
    (91,   365,  "91–365 d"),
    (366,  730,  "1–2 years"),
    (731,  99999,"Over 2 years (dormant)"),
]
BIN_COLORS = ["#1a9641", "#78c679", "#fdae61", "#f46d43", "#d73027"]

fig2, ax2 = plt.subplots(figsize=(8.5, 5.5))

for i, (lo, hi, label) in enumerate(BINS):
    mask = (df["days_since_last_pre_release"] >= lo) & \
           (df["days_since_last_pre_release"] <= hi)
    grp  = df[mask]
    if len(grp) == 0:
        print(f"  Warning: bin '{label}' is empty — skipping", flush=True)
        continue
    n      = len(grp)
    events = int(grp["event"].sum())
    full_label = f"{label}  (n={n:,}, {100*events/n:.0f}% remediated)"
    kmf = KaplanMeierFitter()
    kmf.fit(grp["survival_time_days"], event_observed=grp["event"], label=full_label)
    kmf.plot_survival_function(ax=ax2, ci_show=False, color=BIN_COLORS[i], linewidth=1.8)
    print(f"  Bin '{label}': n={n:,}, events={events:,} ({100*events/n:.1f}%)", flush=True)

ax2.axvline(365, color="grey", linestyle="--", linewidth=0.9, alpha=0.6, label="1-year mark")
ax2.set_xlabel("Days since disclosure", fontsize=11)
ax2.set_ylabel("S(t)  —  probability of remaining unremediated", fontsize=11)
ax2.set_title("Figure 2.  KM survival curves by pre-disclosure activity level (distinct bins)", fontsize=11)
ax2.set_xlim(0, None)
ax2.set_ylim(0, 1.005)
ax2.legend(fontsize=8.5, loc="lower left")
ax2.grid(True, alpha=0.25)
fig2.tight_layout()

out2 = os.path.join(output_dir, f"07b_fig2_km_by_activity_{today}.png")
fig2.savefig(out2, dpi=150, bbox_inches="tight")
print(f"Saved: {out2}", flush=True)
plt.close(fig2)

print("Done.", flush=True)
