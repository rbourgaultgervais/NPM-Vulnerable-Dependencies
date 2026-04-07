"""
13_transitive_cox.py

Survival analysis on transitive_cases.csv — the transitive extension of the primary study.

Mirrors the structure of 07_analysis.py but adapted for the B→X dependency relationship.

Steps:
  1. Descriptive statistics
  2. Kaplan-Meier — overall and stratified by semver_compatible_transitive
  3. Log-rank test: semver_compatible_transitive
  4. Cox Model T-A — stratified by vuln_id, predictors analogous to primary Model A
  5. Activity gradient — event rate and S(365d) by activity window cutoff
  6. Direct vs. transitive comparison — side-by-side key metrics and model coefficients

Output:
  data/output/13_transitive_cox_<date>.txt
  data/output/13_transitive_cox_model_a.csv
  data/output/13_transitive_km.csv
"""

import os
import sys
from datetime import date, datetime

import pandas as pd
import numpy as np
from lifelines import KaplanMeierFitter, CoxPHFitter
from lifelines.statistics import logrank_test

# ── Paths ──────────────────────────────────────────────────────────────────────
base_dir   = os.path.join(os.path.dirname(__file__), "..")
output_dir = os.path.join(base_dir, "data", "output")
os.makedirs(output_dir, exist_ok=True)

today = date.today().strftime("%Y-%m-%d")
OUT_TXT    = os.path.join(output_dir, f"13_transitive_cox_{today}.txt")
OUT_COX_A  = os.path.join(output_dir, "13_transitive_cox_model_a.csv")
OUT_KM     = os.path.join(output_dir, "13_transitive_km.csv")

TRANSITIVE_PATH  = os.path.join(base_dir, "data", "processed", "transitive_cases.csv")
PRIMARY_COX_PATH = os.path.join(base_dir, "data", "output", "07_cox_model_a.csv")

# Primary model A results (hardcoded for comparison — from 07_analysis.py output)
PRIMARY_MODEL_A = {
    "semver_compatible":        {"hr": 0.864, "z": None, "p": "<0.001"},
    "constraint_restrictiveness": {"hr": 1.162, "z": None, "p": "<0.001"},
    "days_since_last_pre_release": {"hr": 0.996, "z": None, "p": "<0.001"},
    "n_pre_disclosure_versions":  {"hr": 1.002, "z": None, "p": "<0.001"},
}

def ts():
    return datetime.now().strftime("%H:%M:%S")

def log(msg, lines):
    print(msg, flush=True)
    lines.append(msg)

def km_summary(kmf, label):
    tl = kmf.timeline
    sf = kmf.survival_function_.iloc[:, 0]
    below = sf[sf <= 0.5]
    km_median = below.index[0] if len(below) > 0 else None
    s365 = float(sf[tl <= 365].iloc[-1]) if any(tl <= 365) else None
    s730 = float(sf[tl <= 730].iloc[-1]) if any(tl <= 730) else None
    return {
        "group":     label,
        "n":         int(kmf.event_table["at_risk"].iloc[0]),
        "events":    int(kmf.event_table["observed"].sum()),
        "km_median": round(km_median, 1) if km_median is not None else "undefined",
        "surv_365d": round(s365, 4) if s365 is not None else None,
        "surv_730d": round(s730, 4) if s730 is not None else None,
    }

# ── Load data ──────────────────────────────────────────────────────────────────

print(f"[{ts()}] Loading transitive_cases.csv ...", flush=True)
df_raw = pd.read_csv(TRANSITIVE_PATH)
print(f"[{ts()}] Loaded {len(df_raw):,} rows", flush=True)

# Apply same filter as primary_clean: exclude practice packages (single pre-disclosure version)
df = df_raw[df_raw["is_practice_package"] == 0].copy()
print(f"[{ts()}] After excluding practice packages: {len(df):,} rows", flush=True)

# Drop rows with missing predictor values
required = ["survival_time_days", "event", "semver_compatible_transitive",
            "constraint_restrictiveness", "days_since_last_pre_release",
            "n_pre_disclosure_versions"]
df = df.dropna(subset=required)
print(f"[{ts()}] After dropping null-predictor rows: {len(df):,} rows", flush=True)
print(flush=True)

lines = []

# ── Step 1: Descriptive statistics ────────────────────────────────────────────

print(f"[{ts()}] Step 1: Descriptive statistics ...", flush=True)

n_total  = len(df)
n_events = int(df["event"].sum())
n_cens   = n_total - n_events
pct_evt  = 100 * n_events / n_total

log("=" * 70, lines)
log("TRANSITIVE EXTENSION — SURVIVAL ANALYSIS", lines)
log(f"Script: 13_transitive_cox.py  |  Date: {today}", lines)
log("=" * 70, lines)
log("", lines)
log("STEP 1: DESCRIPTIVE STATISTICS", lines)
log("-" * 70, lines)
log(f"Input: transitive_cases.csv (practice packages excluded)", lines)
log(f"", lines)
log(f"Overall", lines)
log(f"  Total cases:               {n_total:>10,}", lines)
log(f"  Events (safe release):     {n_events:>10,}  ({pct_evt:.1f}%)", lines)
log(f"  Right-censored:            {n_cens:>10,}  ({100-pct_evt:.1f}%)", lines)
log(f"  Unique B packages:         {df['downstream_package'].nunique():>10,}", lines)
log(f"  Unique X intermediates:    {df['intermediate_package'].nunique():>10,}", lines)
log(f"  Vulnerabilities:           {df['vuln_id'].nunique():>10,}", lines)
log(f"", lines)

ev = df[df["event"] == 1]["survival_time_days"]
log(f"Survival time (days) — events only", lines)
log(f"  Mean:    {ev.mean():.1f}", lines)
log(f"  Median:  {ev.median():.1f}", lines)
log(f"  p25:     {ev.quantile(0.25):.1f}", lines)
log(f"  p75:     {ev.quantile(0.75):.1f}", lines)
log(f"  Max:     {ev.max():.0f}", lines)
log(f"", lines)

# Per vulnerability
log(f"Per vulnerability", lines)
log(f"  {'vuln_id':<28} {'pkg':<12} {'cases':>8} {'events':>8} {'pct':>7} {'s_compat':>9}", lines)
log(f"  {'-'*28} {'-'*12} {'-'*8} {'-'*8} {'-'*7} {'-'*9}", lines)
vuln_meta = {
    "GHSA-4w2v-q235-vp99": "axios",
    "GHSA-8hfj-j24r-96c4": "moment",
    "GHSA-c2qf-rxjj-qqgw": "semver",
    "GHSA-cf4h-3jhx-xvhq": "underscore",
    "GHSA-cph5-m8f7-6c5x": "axios",
    "GHSA-vh95-rmgr-6w4m": "minimist",
    "GHSA-wc69-rhjr-hc9g": "moment",
    "GHSA-xvch-5gv4-984h": "minimist",
}
for vid, grp in df.groupby("vuln_id"):
    n    = len(grp)
    ev_n = int(grp["event"].sum())
    pct  = 100 * ev_n / n
    pkg  = vuln_meta.get(vid, "")
    sc   = 100 * grp["semver_compatible_transitive"].mean()
    log(f"  {vid:<28} {pkg:<12} {n:>8,} {ev_n:>8,} {pct:>6.1f}% {sc:>8.1f}%", lines)
log(f"", lines)

# Safe release mechanism
log(f"Safe release mechanism (events only)", lines)
mech = df[df["event"] == 1]["safe_release_mechanism"].value_counts()
for m, c in mech.items():
    log(f"  {m:<30} {c:>8,}  ({100*c/n_events:.1f}%)", lines)
log(f"", lines)

# semver_compatible_transitive
log(f"semver_compatible_transitive", lines)
for k, grp in df.groupby("semver_compatible_transitive"):
    n    = len(grp)
    ev_n = int(grp["event"].sum())
    pct  = 100 * ev_n / n
    label = "compatible (=1)" if k == 1 else "not compatible (=0)"
    log(f"  {label:<22} {n:>8,} cases  {ev_n:>7,} events  ({pct:.1f}%)", lines)
log(f"", lines)

# Activity distribution
log(f"days_since_last_pre_release", lines)
log(f"  Mean:    {df['days_since_last_pre_release'].mean():.1f}", lines)
log(f"  Median:  {df['days_since_last_pre_release'].median():.1f}", lines)
log(f"  p25:     {df['days_since_last_pre_release'].quantile(0.25):.1f}", lines)
log(f"  p75:     {df['days_since_last_pre_release'].quantile(0.75):.1f}", lines)
log(f"", lines)

# ── Step 2: Kaplan-Meier ──────────────────────────────────────────────────────

print(f"[{ts()}] Step 2: Kaplan-Meier analysis ...", flush=True)

log("STEP 2: KAPLAN-MEIER ANALYSIS", lines)
log("-" * 70, lines)

km_rows = []

# Overall
kmf = KaplanMeierFitter()
kmf.fit(df["survival_time_days"], event_observed=df["event"], label="overall")
row = km_summary(kmf, "overall")
km_rows.append(row)
log(f"Overall: n={row['n']:,}  events={row['events']:,}  "
    f"KM_median={row['km_median']}  S(365d)={row['surv_365d']}", lines)

# By semver_compatible_transitive
log(f"", lines)
log(f"By semver_compatible_transitive:", lines)
for val, label in [(0, "compat=0 (no safe X accessible)"),
                   (1, "compat=1 (safe X accessible)")]:
    sub = df[df["semver_compatible_transitive"] == val]
    kmf = KaplanMeierFitter()
    kmf.fit(sub["survival_time_days"], event_observed=sub["event"], label=label)
    row = km_summary(kmf, label)
    km_rows.append(row)
    log(f"  {label:<32} n={row['n']:>7,}  events={row['events']:>6,}  "
        f"KM_median={str(row['km_median']):>10}  S(365d)={row['surv_365d']}", lines)

# By vulnerability
log(f"", lines)
log(f"By vulnerability:", lines)
for vid, grp in df.groupby("vuln_id"):
    kmf = KaplanMeierFitter()
    kmf.fit(grp["survival_time_days"], event_observed=grp["event"], label=vid)
    row = km_summary(kmf, vid)
    km_rows.append(row)
    log(f"  {vid:<28}  n={row['n']:>7,}  events={row['events']:>6,}  "
        f"KM_median={str(row['km_median']):>10}  S(365d)={row['surv_365d']}", lines)

log(f"", lines)
pd.DataFrame(km_rows).to_csv(OUT_KM, index=False)
print(f"[{ts()}] Saved: {OUT_KM}", flush=True)

# ── Step 3: Log-rank test ─────────────────────────────────────────────────────

print(f"[{ts()}] Step 3: Log-rank test ...", flush=True)

log("STEP 3: LOG-RANK TEST — semver_compatible_transitive", lines)
log("-" * 70, lines)

g0 = df[df["semver_compatible_transitive"] == 0]
g1 = df[df["semver_compatible_transitive"] == 1]
lr = logrank_test(g0["survival_time_days"], g1["survival_time_days"],
                  event_observed_A=g0["event"], event_observed_B=g1["event"])
log(f"  test_statistic = {lr.test_statistic:.4f}  p = {lr.p_value:.2e}", lines)
log(f"", lines)

# ── Step 4: Cox Model T-A ─────────────────────────────────────────────────────

print(f"[{ts()}] Step 4: Cox Model T-A ...", flush=True)

log("STEP 4: COX MODEL T-A", lines)
log("-" * 70, lines)
log("Design: stratified by vuln_id, clustered by downstream_package", lines)
log("Predictors: semver_compatible_transitive, constraint_restrictiveness,", lines)
log("            days_since_last_pre_release, n_pre_disclosure_versions", lines)
log("", lines)

cox_df = df[[
    "survival_time_days",
    "event",
    "semver_compatible_transitive",
    "constraint_restrictiveness",
    "days_since_last_pre_release",
    "n_pre_disclosure_versions",
    "vuln_id",
    "downstream_package",
]].copy()

# Mean-center continuous predictors (same as script 07)
cox_df["days_since_last_pre_release"] = (
    cox_df["days_since_last_pre_release"]
    - cox_df["days_since_last_pre_release"].mean()
)
cox_df["n_pre_disclosure_versions"] = (
    cox_df["n_pre_disclosure_versions"]
    - cox_df["n_pre_disclosure_versions"].mean()
)

cph = CoxPHFitter()
cph.fit(
    cox_df,
    duration_col="survival_time_days",
    event_col="event",
    strata=["vuln_id"],
    cluster_col="downstream_package",
    formula="semver_compatible_transitive + constraint_restrictiveness + "
            "days_since_last_pre_release + n_pre_disclosure_versions",
)

summary = cph.summary
summary["hr"] = np.exp(summary["coef"])
summary["hr_lower"] = np.exp(summary["coef lower 95%"])
summary["hr_upper"] = np.exp(summary["coef upper 95%"])

log(f"{'Covariate':<35} {'HR':>8} {'95% CI':>18} {'z':>8} {'p':>10}", lines)
log(f"  {'-'*35} {'-'*8} {'-'*18} {'-'*8} {'-'*10}", lines)
for cov, row in summary.iterrows():
    ci = f"[{row['hr_lower']:.3f}, {row['hr_upper']:.3f}]"
    p_str = f"{row['p']:>10.4f}" if row["p"] >= 0.0001 else "  <0.0001"
    log(f"  {cov:<35} {row['hr']:>8.3f} {ci:>18} {row['z']:>8.2f} {p_str}", lines)

log(f"", lines)
log(f"  Concordance:  {cph.concordance_index_:.4f}", lines)
log(f"  Log-likelihood ratio test:  {cph.log_likelihood_ratio_test().test_statistic:.2f}  "
    f"p = {cph.log_likelihood_ratio_test().p_value:.2e}", lines)
log(f"", lines)

summary.to_csv(OUT_COX_A, index=True)
print(f"[{ts()}] Saved: {OUT_COX_A}", flush=True)

# ── Step 5: Activity gradient ─────────────────────────────────────────────────

print(f"[{ts()}] Step 5: Activity gradient ...", flush=True)

log("STEP 5: ACTIVITY GRADIENT", lines)
log("-" * 70, lines)
log(f"  {'Activity window':<28} {'n':>8} {'events':>8} {'rate':>8} {'S(365d)':>9}", lines)
log(f"  {'-'*28} {'-'*8} {'-'*8} {'-'*8} {'-'*9}", lines)

cutoffs = [30, 90, 180, 365, 730, None]
labels  = ["≤ 30 days", "≤ 90 days", "≤ 180 days", "≤ 365 days",
           "≤ 730 days", "Full dataset"]

for cutoff, label in zip(cutoffs, labels):
    if cutoff is None:
        sub = df
    else:
        sub = df[df["days_since_last_pre_release"] <= cutoff]
    n    = len(sub)
    ev_n = int(sub["event"].sum())
    rate = 100 * ev_n / n if n > 0 else 0
    kmf  = KaplanMeierFitter()
    kmf.fit(sub["survival_time_days"], event_observed=sub["event"])
    tl = kmf.timeline; sf = kmf.survival_function_.iloc[:, 0]
    s365 = float(sf[tl <= 365].iloc[-1]) if any(tl <= 365) else None
    s365_str = f"{s365:.3f}" if s365 is not None else "N/A"
    log(f"  {label:<28} {n:>8,} {ev_n:>8,} {rate:>7.1f}% {s365_str:>9}", lines)

log(f"", lines)

# ── Step 6: Direct vs. transitive comparison ──────────────────────────────────

print(f"[{ts()}] Step 6: Direct vs. transitive comparison ...", flush=True)

log("STEP 6: DIRECT VS. TRANSITIVE COMPARISON", lines)
log("-" * 70, lines)

log(f"  {'Metric':<40} {'Direct':>12} {'Transitive':>12}", lines)
log(f"  {'-'*40} {'-'*12} {'-'*12}", lines)
log(f"  {'Total cases':<40} {'174,438':>12} {n_total:>12,}", lines)
log(f"  {'Events':<40} {'18,847':>12} {n_events:>12,}", lines)
log(f"  {'Event rate':<40} {'10.8%':>12} {pct_evt:>11.1f}%", lines)
log(f"  {'KM median survival':<40} {'undefined':>12} {'undefined':>12}", lines)
log(f"  {'S(365d)':<40} {'0.919':>12} "
    f"{km_rows[0]['surv_365d'] if km_rows[0]['surv_365d'] else 'N/A':>12}", lines)
log(f"  {'semver_compatible=1 share':<40} {'45.0%':>12} {'26.8%':>12}", lines)
log(f"  {'semver_compat=1 event rate':<40} {'10.3%':>12} "
    f"{100*g1['event'].mean():>11.1f}%", lines)
log(f"  {'semver_compat=0 event rate':<40} {'11.4%':>12} "
    f"{100*g0['event'].mean():>11.1f}%", lines)
log(f"  {'Constraint update share':<40} {'54.0%':>12} {'72.6%':>12}", lines)
log(f"  {'Dependency removed share':<40} {'46.0%':>12} {'27.4%':>12}", lines)
log(f"", lines)

log(f"Cox Model comparison (T-A vs. primary Model A):", lines)
log(f"  {'Covariate':<35} {'Direct HR':>10} {'Transitive HR':>14} {'Direction':>12}", lines)
log(f"  {'-'*35} {'-'*10} {'-'*14} {'-'*12}", lines)

covariate_map = {
    "semver_compatible_transitive": ("semver_compatible", "semver_compatible"),
    "constraint_restrictiveness":   ("constraint_restrictiveness", "constraint_restrictiveness"),
    "days_since_last_pre_release":  ("days_since_last_pre_release", "days_since_last_pre_release"),
    "n_pre_disclosure_versions":    ("n_pre_disclosure_versions", "n_pre_disclosure_versions"),
}

direct_hrs = {
    "semver_compatible":           0.864,
    "constraint_restrictiveness":  1.162,
    "days_since_last_pre_release": 0.996,
    "n_pre_disclosure_versions":   1.002,
}

for trans_cov, (display, direct_key) in covariate_map.items():
    if trans_cov in summary.index:
        t_hr = summary.loc[trans_cov, "hr"]
        d_hr = direct_hrs.get(direct_key, None)
        d_hr_str = f"{d_hr:.3f}" if d_hr else "N/A"
        same_dir = "SAME" if (d_hr and ((t_hr > 1) == (d_hr > 1))) else "REVERSED"
        log(f"  {trans_cov:<35} {d_hr_str:>10} {t_hr:>14.3f} {same_dir:>12}", lines)

log(f"", lines)
log(f"Key finding: semver_compatible_transitive HR direction compared to direct:", lines)
t_sc_hr = summary.loc["semver_compatible_transitive", "hr"]
log(f"  Direct:     HR = 0.864 (compat=1 → SLOWER remediation — forced-decision effect)", lines)
log(f"  Transitive: HR = {t_sc_hr:.3f} ({'compat=1 → FASTER' if t_sc_hr > 1 else 'compat=1 → SLOWER'} remediation)", lines)
if t_sc_hr > 1:
    log(f"  Direction REVERSED — passive pathway: B's constraint already covers safe X,", lines)
    log(f"  any new B publish naturally resolves to safe X without deliberate action.", lines)
else:
    log(f"  Direction SAME as direct — forced-decision effect persists transitively.", lines)
log(f"", lines)

# ── Write output file ──────────────────────────────────────────────────────────

with open(OUT_TXT, "w", encoding="utf-8") as f:
    f.write("\n".join(lines))

print(f"", flush=True)
print(f"[{ts()}] ══════════════════════════════════════════════", flush=True)
print(f"[{ts()}] SCRIPT 13 COMPLETE", flush=True)
print(f"[{ts()}] Output: {OUT_TXT}", flush=True)
print(f"[{ts()}] ══════════════════════════════════════════════", flush=True)
