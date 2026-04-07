"""
13b_figures.py

Kaplan-Meier visualization for paper Figure 3.

Figure 3: KM survival curves for transitive depth-2 exposure cases (practice packages
          excluded, n = 135,383), stratified by semver_compatible_transitive (compat=0
          vs compat=1), overlaid with the primary direct-analysis overall curve for
          comparison.

Illustrates:
  - compat=1 transitive remediates substantially faster (passive pathway)
  - compat=0 transitive tracks the direct overall curve (passive pathway absent)
  - Direction reversal relative to the primary semver_compatible finding

Output written to data/output/ with a date-stamped filename:
    data/output/13b_fig3_km_transitive_YYYY-MM-DD.png
"""

import os
from datetime import date

import pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from lifelines import KaplanMeierFitter

# ── Paths ──────────────────────────────────────────────────────────────────────
base_dir        = os.path.join(os.path.dirname(__file__), "..")
transitive_path = os.path.join(base_dir, "data", "processed", "transitive_cases.csv")
direct_path     = os.path.join(base_dir, "data", "processed", "primary_clean.csv")
output_dir      = os.path.join(base_dir, "data", "output")
today           = date.today().isoformat()

# ── Load ───────────────────────────────────────────────────────────────────────
print(f"Loading {transitive_path} ...", flush=True)
trans = pd.read_csv(transitive_path)
print(f"  {len(trans):,} rows, {int(trans['event'].sum()):,} events before exclusions", flush=True)

# Apply same practice-package exclusion as primary analysis and Cox model T-A
trans = trans[trans["n_pre_disclosure_versions"] > 1].copy()
print(f"  {len(trans):,} rows after practice-package exclusion (n_pre_disclosure_versions > 1)",
      flush=True)

print(f"Loading {direct_path} ...", flush=True)
direct = pd.read_csv(direct_path)
print(f"  {len(direct):,} rows, {int(direct['event'].sum()):,} events (direct overall)", flush=True)

# ── Split transitive by semver_compatible_transitive ──────────────────────────
t0 = trans[trans["semver_compatible_transitive"] == 0]
t1 = trans[trans["semver_compatible_transitive"] == 1]

print(f"\nTransitive Cox sample breakdown:", flush=True)
print(f"  compat=0: {len(t0):,} cases, {int(t0['event'].sum()):,} events "
      f"({100*t0['event'].mean():.1f}%)", flush=True)
print(f"  compat=1: {len(t1):,} cases, {int(t1['event'].sum()):,} events "
      f"({100*t1['event'].mean():.1f}%)", flush=True)
print(f"  Direct overall: {len(direct):,} cases, {int(direct['event'].sum()):,} events "
      f"({100*direct['event'].mean():.1f}%)", flush=True)

# ── Figure 3 ──────────────────────────────────────────────────────────────────
fig, ax = plt.subplots(figsize=(8.5, 5.5))

# Direct overall — grey dashed, plotted first so it sits behind the transitive curves
n_d   = len(direct)
evt_d = int(direct["event"].sum())
kmf_d = KaplanMeierFitter()
kmf_d.fit(direct["survival_time_days"], event_observed=direct["event"],
          label=f"Direct overall  (n={n_d:,}, {100*evt_d/n_d:.1f}% remediated)")
kmf_d.plot_survival_function(ax=ax, ci_show=False, color="#888888",
                              linestyle="--", linewidth=1.8)

# Transitive compat=0 — orange/red
n0   = len(t0)
evt0 = int(t0["event"].sum())
kmf0 = KaplanMeierFitter()
kmf0.fit(t0["survival_time_days"], event_observed=t0["event"],
         label=f"Transitive compat=0  (n={n0:,}, {100*evt0/n0:.1f}% remediated)")
kmf0.plot_survival_function(ax=ax, ci_show=False, color="#e07020", linewidth=2.0)

# Transitive compat=1 — blue/teal
n1   = len(t1)
evt1 = int(t1["event"].sum())
kmf1 = KaplanMeierFitter()
kmf1.fit(t1["survival_time_days"], event_observed=t1["event"],
         label=f"Transitive compat=1  (n={n1:,}, {100*evt1/n1:.1f}% remediated)")
kmf1.plot_survival_function(ax=ax, ci_show=False, color="#1a7abf", linewidth=2.0)

ax.axvline(365, color="grey", linestyle=":", linewidth=0.9, alpha=0.5, label="1-year mark")
ax.set_xlabel("Days since vulnerability disclosure", fontsize=11)
ax.set_ylabel("S(t)  —  probability of remaining unremediated", fontsize=11)
ax.set_title("Figure 3.  Transitive depth-2 vs. direct", fontsize=11)
ax.set_xlim(0, None)
ax.set_ylim(0, 1.005)
ax.legend(fontsize=9, loc="lower left")
ax.grid(True, alpha=0.25)
fig.tight_layout()

out = os.path.join(output_dir, f"13b_fig3_km_transitive_{today}.png")
fig.savefig(out, dpi=150, bbox_inches="tight")
print(f"\nSaved: {out}", flush=True)
plt.close(fig)

print("Done.", flush=True)
