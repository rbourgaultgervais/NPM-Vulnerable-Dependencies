"""
07_analysis.py

Survival analysis on primary_clean.csv.

Steps (each checkpointed):
  1. Descriptive statistics — overall and per vulnerability
  2. Kaplan-Meier analysis — overall and stratified by key predictors
  3. Log-rank tests — for each stratification variable
  4. Cox Model A — stratified by vuln_id, package-level covariates only (primary model)
  5. Cox Model B — vuln-level covariates (severity, days_to_fix_available), no stratification
  6. Cox Model C — interaction terms (semver_compatible x activity, constraint x activity)
  7. Activity timeline — event rate and S(365d) by activity window cutoff
  8. Sensitivity check — Model A rerun on primary_full, side-by-side comparison

Output (terminal + files):
  data/output/07_descriptive.txt
  data/output/07_km_tables.csv
  data/output/07_logrank.csv
  data/output/07_cox_model_a.csv
  data/output/07_cox_model_b.csv
  data/output/07_cox_model_c.csv
  data/output/07_activity_timeline.csv
  data/output/07_sensitivity_primary_full.csv
  data/output/07_sensitivity_comparison.csv

Checkpoint: data/output/07_checkpoint.json
  Tracks which steps are complete. On resume, skips completed steps.
"""

import os
import sys
import json
from datetime import datetime

import pandas as pd
import numpy as np
from lifelines import KaplanMeierFitter, CoxPHFitter
from lifelines.statistics import logrank_test, multivariate_logrank_test

# ── Paths ──────────────────────────────────────────────────────────────────────
base_dir    = os.path.join(os.path.dirname(__file__), "..")
output_dir  = os.path.join(base_dir, "data", "output")
os.makedirs(output_dir, exist_ok=True)

input_path      = os.path.join(base_dir, "data", "processed", "primary_clean.csv")
checkpoint_path = os.path.join(output_dir, "07_checkpoint.json")

OUT_DESCRIPTIVE = os.path.join(output_dir, "07_descriptive.txt")
OUT_KM          = os.path.join(output_dir, "07_km_tables.csv")
OUT_LOGRANK     = os.path.join(output_dir, "07_logrank.csv")
OUT_COX_A       = os.path.join(output_dir, "07_cox_model_a.csv")
OUT_COX_B       = os.path.join(output_dir, "07_cox_model_b.csv")

# ── Helpers ────────────────────────────────────────────────────────────────────

def ts():
    return datetime.now().strftime("%H:%M:%S")

def load_checkpoint():
    if os.path.exists(checkpoint_path):
        with open(checkpoint_path) as f:
            return json.load(f)
    return {"completed": []}

def save_checkpoint(cp):
    with open(checkpoint_path, "w") as f:
        json.dump(cp, f, indent=2)

def log(msg, fh=None):
    """Print to terminal and optionally write to file handle."""
    print(msg, flush=True)
    if fh:
        fh.write(msg + "\n")

# ── Step 1: Descriptive statistics ────────────────────────────────────────────

def step_descriptive(df, cp):
    if "descriptive" in cp["completed"]:
        print(f"[{ts()}] Step 1: skipping descriptive stats (already done)", flush=True)
        return

    print(f"[{ts()}] Step 1: Descriptive statistics ...", flush=True)

    lines = []
    lines.append("=" * 70)
    lines.append("DESCRIPTIVE STATISTICS — primary_clean")
    lines.append("=" * 70)

    # Overall
    n_total  = len(df)
    n_events = int(df["event"].sum())
    n_cens   = n_total - n_events
    pct_evt  = 100 * n_events / n_total
    lines.append(f"\nOverall")
    lines.append(f"  Total cases:      {n_total:>10,}")
    lines.append(f"  Events:           {n_events:>10,}  ({pct_evt:.1f}%)")
    lines.append(f"  Right-censored:   {n_cens:>10,}  ({100-pct_evt:.1f}%)")
    lines.append(f"  Unique packages:  {df['downstream_package'].nunique():>10,}")
    lines.append(f"  Vulnerabilities:  {df['vuln_id'].nunique():>10,}")

    # Survival time
    lines.append(f"\nSurvival time (days) — all cases")
    lines.append(f"  Mean:    {df['survival_time_days'].mean():.1f}")
    lines.append(f"  Median:  {df['survival_time_days'].median():.1f}")
    lines.append(f"  Min:     {df['survival_time_days'].min():.0f}")
    lines.append(f"  Max:     {df['survival_time_days'].max():.0f}")

    lines.append(f"\nSurvival time (days) — events only")
    ev = df[df["event"] == 1]["survival_time_days"]
    lines.append(f"  Mean:    {ev.mean():.1f}")
    lines.append(f"  Median:  {ev.median():.1f}")
    lines.append(f"  Min:     {ev.min():.0f}")
    lines.append(f"  Max:     {ev.max():.0f}")

    # Per vulnerability
    lines.append(f"\nPer vulnerability")
    lines.append(f"  {'vuln_id':<28} {'pkg':<12} {'sev':<10} {'cases':>8} {'events':>8} {'pct':>7} {'fix_lag':>8}")
    lines.append(f"  {'-'*28} {'-'*12} {'-'*10} {'-'*8} {'-'*8} {'-'*7} {'-'*8}")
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
        sev  = grp["severity"].iloc[0]
        lag  = int(grp["days_to_fix_available"].iloc[0])
        pkg  = vuln_meta.get(vid, "")
        lines.append(f"  {vid:<28} {pkg:<12} {sev:<10} {n:>8,} {ev_n:>8,} {pct:>6.1f}% {lag:>7}d")

    # Safe release mechanism
    lines.append(f"\nSafe release mechanism (events only)")
    mech = df[df["event"] == 1]["safe_release_mechanism"].value_counts()
    for m, c in mech.items():
        lines.append(f"  {m:<25} {c:>8,}  ({100*c/n_events:.1f}%)")

    # Predictor distributions
    lines.append(f"\nconstraint_restrictiveness distribution")
    cr = df["constraint_restrictiveness"].value_counts().sort_index()
    labels = {1: "wildcard (*)", 2: "range (>=)", 3: "caret (^)", 4: "tilde (~)", 5: "exact"}
    for k, c in cr.items():
        lines.append(f"  {k} {labels.get(k,''):<15} {c:>8,}  ({100*c/n_total:.1f}%)")

    lines.append(f"\nsemver_compatible")
    sc = df["semver_compatible"].value_counts().sort_index()
    for k, c in sc.items():
        label = "compatible" if k == 1 else "not compatible"
        lines.append(f"  {k} {label:<18} {c:>8,}  ({100*c/n_total:.1f}%)")

    lines.append(f"\ndays_since_last_pre_release")
    lines.append(f"  Mean:    {df['days_since_last_pre_release'].mean():.1f}")
    lines.append(f"  Median:  {df['days_since_last_pre_release'].median():.1f}")
    lines.append(f"  p25:     {df['days_since_last_pre_release'].quantile(0.25):.1f}")
    lines.append(f"  p75:     {df['days_since_last_pre_release'].quantile(0.75):.1f}")

    lines.append(f"\nn_pre_disclosure_versions")
    lines.append(f"  Mean:    {df['n_pre_disclosure_versions'].mean():.1f}")
    lines.append(f"  Median:  {df['n_pre_disclosure_versions'].median():.1f}")
    lines.append(f"  p25:     {df['n_pre_disclosure_versions'].quantile(0.25):.1f}")
    lines.append(f"  p75:     {df['n_pre_disclosure_versions'].quantile(0.75):.1f}")

    lines.append("")

    output = "\n".join(lines)
    print(output, flush=True)

    with open(OUT_DESCRIPTIVE, "w") as f:
        f.write(output)
    print(f"[{ts()}] Saved: {OUT_DESCRIPTIVE}", flush=True)

    cp["completed"].append("descriptive")
    save_checkpoint(cp)

# ── Step 2: Kaplan-Meier analysis ─────────────────────────────────────────────

def km_summary(kmf, label):
    """Return a summary row dict from a fitted KaplanMeierFitter."""
    tl = kmf.timeline
    sf = kmf.survival_function_.iloc[:, 0]
    # KM median: first time where survival <= 0.5
    below = sf[sf <= 0.5]
    km_median = below.index[0] if len(below) > 0 else None
    # Survival at 365 and 730 days
    s365 = sf[tl <= 365].iloc[-1] if any(tl <= 365) else None
    s730 = sf[tl <= 730].iloc[-1] if any(tl <= 730) else None
    return {
        "group":     label,
        "n":         kmf.event_table["at_risk"].iloc[0],
        "events":    int(kmf.event_table["observed"].sum()),
        "km_median": round(km_median, 1) if km_median is not None else "undefined",
        "surv_365d": round(float(s365), 4) if s365 is not None else None,
        "surv_730d": round(float(s730), 4) if s730 is not None else None,
    }

def step_km(df, cp):
    if "km" in cp["completed"]:
        print(f"[{ts()}] Step 2: skipping KM analysis (already done)", flush=True)
        return

    print(f"[{ts()}] Step 2: Kaplan-Meier analysis ...", flush=True)

    rows = []
    kmf  = KaplanMeierFitter()

    # Overall
    kmf.fit(df["survival_time_days"], event_observed=df["event"], label="overall")
    r = km_summary(kmf, "overall")
    rows.append(r)
    print(f"[{ts()}]   Overall — n={r['n']:,}  events={r['events']:,}  KM median={r['km_median']}d  S(365d)={r['surv_365d']}  S(730d)={r['surv_730d']}", flush=True)

    # By vuln_id
    print(f"[{ts()}]   By vuln_id:", flush=True)
    for vid, grp in df.groupby("vuln_id"):
        kmf.fit(grp["survival_time_days"], event_observed=grp["event"], label=vid)
        r = km_summary(kmf, f"vuln_id={vid}")
        rows.append(r)
        print(f"[{ts()}]     {vid}  events={r['events']:,}  KM median={r['km_median']}d  S(365d)={r['surv_365d']}", flush=True)

    # By semver_compatible
    print(f"[{ts()}]   By semver_compatible:", flush=True)
    for val, grp in df.groupby("semver_compatible"):
        label = f"semver_compatible={int(val)}"
        kmf.fit(grp["survival_time_days"], event_observed=grp["event"], label=label)
        r = km_summary(kmf, label)
        rows.append(r)
        print(f"[{ts()}]     {label}  events={r['events']:,}  KM median={r['km_median']}d  S(365d)={r['surv_365d']}", flush=True)

    # By constraint_restrictiveness
    print(f"[{ts()}]   By constraint_restrictiveness:", flush=True)
    for val, grp in df.groupby("constraint_restrictiveness"):
        label = f"constraint_restrictiveness={int(val)}"
        kmf.fit(grp["survival_time_days"], event_observed=grp["event"], label=label)
        r = km_summary(kmf, label)
        rows.append(r)
        print(f"[{ts()}]     {label}  events={r['events']:,}  KM median={r['km_median']}d  S(365d)={r['surv_365d']}", flush=True)

    # By severity
    print(f"[{ts()}]   By severity:", flush=True)
    for val, grp in df.groupby("severity"):
        label = f"severity={val}"
        kmf.fit(grp["survival_time_days"], event_observed=grp["event"], label=label)
        r = km_summary(kmf, label)
        rows.append(r)
        print(f"[{ts()}]     {label}  events={r['events']:,}  KM median={r['km_median']}d  S(365d)={r['surv_365d']}", flush=True)

    km_df = pd.DataFrame(rows)
    km_df.to_csv(OUT_KM, index=False)
    print(f"[{ts()}] Saved: {OUT_KM}", flush=True)

    cp["completed"].append("km")
    save_checkpoint(cp)

# ── Step 3: Log-rank tests ─────────────────────────────────────────────────────

def step_logrank(df, cp):
    if "logrank" in cp["completed"]:
        print(f"[{ts()}] Step 3: skipping log-rank tests (already done)", flush=True)
        return

    print(f"[{ts()}] Step 3: Log-rank tests ...", flush=True)

    rows = []

    tests = [
        ("semver_compatible",          "binary"),
        ("constraint_restrictiveness", "multivariate"),
        ("severity",                   "multivariate"),
        ("vuln_id",                    "multivariate"),
    ]

    for col, kind in tests:
        if kind == "binary":
            groups = df[col].dropna().unique()
            if len(groups) == 2:
                g0 = df[df[col] == groups[0]]
                g1 = df[df[col] == groups[1]]
                result = logrank_test(
                    g0["survival_time_days"], g1["survival_time_days"],
                    event_observed_A=g0["event"], event_observed_B=g1["event"]
                )
                p = result.p_value
                stat = result.test_statistic
                rows.append({"variable": col, "test": "log-rank", "statistic": round(stat, 4), "p_value": round(p, 6), "groups": 2})
                sig = "***" if p < 0.001 else "**" if p < 0.01 else "*" if p < 0.05 else ""
                print(f"[{ts()}]   {col:<32} p={p:.6f} {sig}", flush=True)
        else:
            result = multivariate_logrank_test(
                df["survival_time_days"], df[col], event_observed=df["event"]
            )
            p = result.p_value
            stat = result.test_statistic
            n_groups = df[col].nunique()
            rows.append({"variable": col, "test": "multivariate log-rank", "statistic": round(stat, 4), "p_value": round(p, 6), "groups": n_groups})
            sig = "***" if p < 0.001 else "**" if p < 0.01 else "*" if p < 0.05 else ""
            print(f"[{ts()}]   {col:<32} p={p:.6f} {sig}  (groups={n_groups})", flush=True)

    lr_df = pd.DataFrame(rows)
    lr_df.to_csv(OUT_LOGRANK, index=False)
    print(f"[{ts()}] Saved: {OUT_LOGRANK}", flush=True)

    cp["completed"].append("logrank")
    save_checkpoint(cp)

# ── Step 4: Cox Model A (stratified by vuln_id) ───────────────────────────────

def step_cox_a(df, cp):
    if "cox_a" in cp["completed"]:
        print(f"[{ts()}] Step 4: skipping Cox Model A (already done)", flush=True)
        return

    print(f"[{ts()}] Step 4: Cox Model A (stratified by vuln_id) ...", flush=True)
    print(f"[{ts()}]   Covariates: semver_compatible, constraint_restrictiveness, days_since_last_pre_release, n_pre_disclosure_versions", flush=True)
    print(f"[{ts()}]   Strata: vuln_id  |  Cluster: downstream_package", flush=True)

    covariates = [
        "survival_time_days", "event",
        "semver_compatible", "constraint_restrictiveness",
        "days_since_last_pre_release", "n_pre_disclosure_versions",
        "vuln_id", "downstream_package",
    ]
    model_df = df[covariates].copy()

    cph = CoxPHFitter()
    print(f"[{ts()}]   Fitting model ...", flush=True)
    cph.fit(
        model_df,
        duration_col="survival_time_days",
        event_col="event",
        strata=["vuln_id"],
        cluster_col="downstream_package",
        formula="semver_compatible + constraint_restrictiveness + days_since_last_pre_release + n_pre_disclosure_versions",
    )
    print(f"[{ts()}]   Fit complete. Computing summary ...", flush=True)

    print(f"\n{cph.summary.to_string()}\n", flush=True)
    print(f"[{ts()}]   Concordance: {cph.concordance_index_:.4f}", flush=True)

    summary = cph.summary.copy()
    summary["concordance_index"] = cph.concordance_index_
    summary.to_csv(OUT_COX_A)
    print(f"[{ts()}] Saved: {OUT_COX_A}", flush=True)

    cp["completed"].append("cox_a")
    save_checkpoint(cp)

# ── Step 5: Cox Model B (vuln-level covariates) ───────────────────────────────

def step_cox_b(df, cp):
    if "cox_b" in cp["completed"]:
        print(f"[{ts()}] Step 5: skipping Cox Model B (already done)", flush=True)
        return

    print(f"[{ts()}] Step 5: Cox Model B (vuln-level covariates, no stratification) ...", flush=True)
    print(f"[{ts()}]   Covariates: semver_compatible, constraint_restrictiveness, days_since_last_pre_release, n_pre_disclosure_versions, severity_ordinal, days_to_fix_available", flush=True)
    print(f"[{ts()}]   Note: no cluster_col — secondary model, unclustered standard errors", flush=True)

    # Encode severity as ordinal: MODERATE=1, HIGH=2, CRITICAL=3
    severity_map = {"MODERATE": 1, "HIGH": 2, "CRITICAL": 3}
    df = df.copy()
    df["severity_ordinal"] = df["severity"].map(severity_map)

    covariates = [
        "survival_time_days", "event",
        "semver_compatible", "constraint_restrictiveness",
        "days_since_last_pre_release", "n_pre_disclosure_versions",
        "severity_ordinal", "days_to_fix_available",
    ]
    model_df = df[covariates].copy()

    cph = CoxPHFitter()
    print(f"[{ts()}]   Fitting model ...", flush=True)
    cph.fit(
        model_df,
        duration_col="survival_time_days",
        event_col="event",
        formula="semver_compatible + constraint_restrictiveness + days_since_last_pre_release + n_pre_disclosure_versions + severity_ordinal + days_to_fix_available",
    )
    print(f"[{ts()}]   Fit complete. Computing summary ...", flush=True)

    print(f"\n{cph.summary.to_string()}\n", flush=True)
    print(f"[{ts()}]   Concordance: {cph.concordance_index_:.4f}", flush=True)

    summary = cph.summary.copy()
    summary["concordance_index"] = cph.concordance_index_
    summary.to_csv(OUT_COX_B)
    print(f"[{ts()}] Saved: {OUT_COX_B}", flush=True)

    cp["completed"].append("cox_b")
    save_checkpoint(cp)

# ── Step 6: Cox Model C (interaction terms) ───────────────────────────────────

OUT_COX_C = os.path.join(output_dir, "07_cox_model_c.csv")
OUT_COX_D = os.path.join(output_dir, "07_cox_model_d.csv")

def step_cox_c(df, cp):
    if "cox_c" in cp["completed"]:
        print(f"[{ts()}] Step 6: skipping Cox Model C (already done)", flush=True)
        return

    print(f"[{ts()}] Step 6: Cox Model C (interaction terms) ...", flush=True)
    print(f"[{ts()}]   Base covariates: semver_compatible, constraint_restrictiveness, days_since_last_pre_release, n_pre_disclosure_versions", flush=True)
    print(f"[{ts()}]   Interactions: semver_compatible × days_since_last_pre_release", flush=True)
    print(f"[{ts()}]                 constraint_restrictiveness × days_since_last_pre_release", flush=True)
    print(f"[{ts()}]   Strata: vuln_id  |  Cluster: downstream_package", flush=True)

    df = df.copy()
    # Mean-center days_since_last_pre_release for interpretability
    mean_activity = df["days_since_last_pre_release"].mean()
    df["activity_c"] = df["days_since_last_pre_release"] - mean_activity
    df["semver_x_activity"] = df["semver_compatible"] * df["activity_c"]
    df["restrict_x_activity"] = df["constraint_restrictiveness"] * df["activity_c"]

    print(f"[{ts()}]   days_since_last_pre_release mean-centered at {mean_activity:.1f} days", flush=True)

    covariates = [
        "survival_time_days", "event",
        "semver_compatible", "constraint_restrictiveness",
        "activity_c", "n_pre_disclosure_versions",
        "semver_x_activity", "restrict_x_activity",
        "vuln_id", "downstream_package",
    ]
    model_df = df[covariates].copy()

    cph = CoxPHFitter()
    print(f"[{ts()}]   Fitting model ...", flush=True)
    cph.fit(
        model_df,
        duration_col="survival_time_days",
        event_col="event",
        strata=["vuln_id"],
        cluster_col="downstream_package",
        formula="semver_compatible + constraint_restrictiveness + activity_c + n_pre_disclosure_versions + semver_x_activity + restrict_x_activity",
    )
    print(f"[{ts()}]   Fit complete. Computing summary ...", flush=True)

    print(f"\n{cph.summary.to_string()}\n", flush=True)
    print(f"[{ts()}]   Concordance: {cph.concordance_index_:.4f}", flush=True)

    # Interpretation guide
    print(f"[{ts()}]   Interpretation:", flush=True)
    coef_sx = cph.summary.loc["semver_x_activity", "coef"] if "semver_x_activity" in cph.summary.index else None
    coef_rx = cph.summary.loc["restrict_x_activity", "coef"] if "restrict_x_activity" in cph.summary.index else None
    if coef_sx is not None:
        direction = "weakens" if coef_sx > 0 else "strengthens"
        print(f"[{ts()}]     semver_compatible effect {direction} as inactivity increases (coef={coef_sx:.4f})", flush=True)
    if coef_rx is not None:
        direction = "weakens" if coef_rx < 0 else "strengthens"
        print(f"[{ts()}]     constraint_restrictiveness effect {direction} as inactivity increases (coef={coef_rx:.4f})", flush=True)

    summary = cph.summary.copy()
    summary["concordance_index"] = cph.concordance_index_
    summary["activity_mean_center"] = mean_activity
    summary.to_csv(OUT_COX_C)
    print(f"[{ts()}] Saved: {OUT_COX_C}", flush=True)

    cp["completed"].append("cox_c")
    save_checkpoint(cp)

# ── Step 6b: Cox Model D (Model A + n_maintainers_cat) ────────────────────────

def step_cox_d(df, cp):
    if "cox_d" in cp["completed"]:
        print(f"[{ts()}] Step 6b: skipping Cox Model D (already done)", flush=True)
        return

    print(f"[{ts()}] Step 6b: Cox Model D (Model A + n_maintainers_cat) ...", flush=True)
    print(f"[{ts()}]   Covariates: semver_compatible, constraint_restrictiveness,", flush=True)
    print(f"[{ts()}]               days_since_last_pre_release, n_pre_disclosure_versions,", flush=True)
    print(f"[{ts()}]               n_maintainers_cat (1=solo / 2=two / 3=3-5 / 4=6+)", flush=True)
    print(f"[{ts()}]   Strata: vuln_id  |  Cluster: downstream_package", flush=True)
    print(f"[{ts()}]   Note: post-hoc exploratory addition — not in original model design", flush=True)

    if "n_maintainers_cat" not in df.columns:
        print(f"[{ts()}]   n_maintainers_cat not found — skipping Model D", flush=True)
        return

    before = len(df)
    model_df = df[[
        "survival_time_days", "event",
        "semver_compatible", "constraint_restrictiveness",
        "days_since_last_pre_release", "n_pre_disclosure_versions",
        "n_maintainers_cat", "vuln_id", "downstream_package",
    ]].dropna().copy()
    dropped = before - len(model_df)
    print(f"[{ts()}]   Rows used: {len(model_df):,}  (dropped {dropped:,} with missing n_maintainers_cat)", flush=True)

    cph = CoxPHFitter()
    print(f"[{ts()}]   Fitting model ...", flush=True)
    cph.fit(
        model_df,
        duration_col="survival_time_days",
        event_col="event",
        strata=["vuln_id"],
        cluster_col="downstream_package",
        formula="semver_compatible + constraint_restrictiveness + days_since_last_pre_release + n_pre_disclosure_versions + n_maintainers_cat",
    )
    print(f"[{ts()}]   Fit complete. Computing summary ...", flush=True)

    print(f"\n{cph.summary.to_string()}\n", flush=True)
    print(f"[{ts()}]   Concordance: {cph.concordance_index_:.4f}", flush=True)

    # Side-by-side comparison with Model A on same rows
    print(f"\n[{ts()}]   Comparison with Model A (same rows, without n_maintainers_cat):", flush=True)
    cph_a = CoxPHFitter()
    cph_a.fit(
        model_df,
        duration_col="survival_time_days",
        event_col="event",
        strata=["vuln_id"],
        cluster_col="downstream_package",
        formula="semver_compatible + constraint_restrictiveness + days_since_last_pre_release + n_pre_disclosure_versions",
    )
    covs = ["semver_compatible", "constraint_restrictiveness",
            "days_since_last_pre_release", "n_pre_disclosure_versions"]
    print(f"  {'covariate':<32} {'Model A HR':>12} {'Model D HR':>12} {'change':>8}", flush=True)
    print(f"  {'-'*32} {'-'*12} {'-'*12} {'-'*8}", flush=True)
    for cov in covs:
        hr_a = cph_a.summary.loc[cov, "exp(coef)"]
        hr_d = cph.summary.loc[cov, "exp(coef)"]
        pct_change = 100 * (hr_d - hr_a) / hr_a
        print(f"  {cov:<32} {hr_a:>12.4f} {hr_d:>12.4f} {pct_change:>+7.1f}%", flush=True)
    print(f"  Concordance — Model A: {cph_a.concordance_index_:.4f}  Model D: {cph.concordance_index_:.4f}", flush=True)

    summary = cph.summary.copy()
    summary["concordance_index"] = cph.concordance_index_
    summary["note"] = "post-hoc exploratory — n_maintainers_cat added 2026-03-26"
    summary.to_csv(OUT_COX_D)
    print(f"[{ts()}] Saved: {OUT_COX_D}", flush=True)

    cp["completed"].append("cox_d")
    save_checkpoint(cp)


# ── Step 7: Activity timeline descriptive ─────────────────────────────────────

OUT_ACTIVITY_TIMELINE = os.path.join(output_dir, "07_activity_timeline.csv")

def step_activity_timeline(df, cp):
    if "activity_timeline" in cp["completed"]:
        print(f"[{ts()}] Step 7: skipping activity timeline (already done)", flush=True)
        return

    print(f"[{ts()}] Step 7: Activity timeline descriptive ...", flush=True)

    # Monthly cutoffs for first 12 months, then quarterly to 24 months
    monthly   = list(range(30, 366, 30))           # 30, 60, ..., 360
    quarterly = [456, 548, 639, 730]               # ~15, 18, 21, 24 months
    cutoffs   = monthly + quarterly

    rows = []
    kmf = KaplanMeierFitter()

    for cutoff in cutoffs:
        sub = df[df["days_since_last_pre_release"] <= cutoff]
        n       = len(sub)
        events  = int(sub["event"].sum())
        evt_pct = 100 * events / n if n > 0 else 0

        # S(365d) from KM
        kmf.fit(sub["survival_time_days"], event_observed=sub["event"])
        sf   = kmf.survival_function_.iloc[:, 0]
        tl   = kmf.timeline
        s365 = float(sf[tl <= 365].iloc[-1]) if any(tl <= 365) else None

        rows.append({
            "cutoff_days":        cutoff,
            "cutoff_label":       f"{cutoff}d",
            "n":                  n,
            "events":             events,
            "event_rate_pct":     round(evt_pct, 2),
            "surv_365d":          round(s365, 4) if s365 is not None else None,
        })

        s365_str = f"{s365:.4f}" if s365 is not None else "N/A"
        print(f"[{ts()}]   <=={cutoff:>4}d  n={n:>7,}  events={events:>6,}  rate={evt_pct:>5.1f}%  S(365d)={s365_str}", flush=True)

    timeline_df = pd.DataFrame(rows)
    timeline_df.to_csv(OUT_ACTIVITY_TIMELINE, index=False)
    print(f"[{ts()}] Saved: {OUT_ACTIVITY_TIMELINE}", flush=True)

    cp["completed"].append("activity_timeline")
    save_checkpoint(cp)

# ── Step 8: Sensitivity check — Model A on primary_full ───────────────────────

OUT_SENSITIVITY     = os.path.join(output_dir, "07_sensitivity_primary_full.csv")
OUT_SENSITIVITY_CMP = os.path.join(output_dir, "07_sensitivity_comparison.csv")

def step_sensitivity(cp):
    if "sensitivity" in cp["completed"]:
        print(f"[{ts()}] Step 8: skipping sensitivity check (already done)", flush=True)
        return

    print(f"[{ts()}] Step 8: Sensitivity check — Model A on primary_full ...", flush=True)

    full_path = os.path.join(base_dir, "data", "processed", "primary_full.csv")
    df_full = pd.read_csv(full_path)
    print(f"[{ts()}]   Loaded primary_full: {len(df_full):,} rows  ({int(df_full['event'].sum()):,} events)", flush=True)

    covariates = [
        "survival_time_days", "event",
        "semver_compatible", "constraint_restrictiveness",
        "days_since_last_pre_release", "n_pre_disclosure_versions",
        "vuln_id", "downstream_package",
    ]
    model_df = df_full[covariates].copy()

    cph = CoxPHFitter()
    print(f"[{ts()}]   Fitting model ...", flush=True)
    cph.fit(
        model_df,
        duration_col="survival_time_days",
        event_col="event",
        strata=["vuln_id"],
        cluster_col="downstream_package",
        formula="semver_compatible + constraint_restrictiveness + days_since_last_pre_release + n_pre_disclosure_versions",
    )
    print(f"[{ts()}]   Fit complete. Computing summary ...", flush=True)

    summary_full = cph.summary.copy()
    summary_full["dataset"] = "primary_full"
    summary_full["concordance_index"] = cph.concordance_index_
    summary_full.to_csv(OUT_SENSITIVITY)
    print(f"[{ts()}] Saved: {OUT_SENSITIVITY}", flush=True)

    # Side-by-side comparison with primary_clean Model A
    print(f"\n[{ts()}]   Side-by-side comparison (Model A):", flush=True)
    clean_summary = pd.read_csv(OUT_COX_A, index_col=0)

    covs = ["semver_compatible", "constraint_restrictiveness",
            "days_since_last_pre_release", "n_pre_disclosure_versions"]

    rows = []
    header = f"  {'covariate':<32} {'clean_HR':>10} {'full_HR':>10} {'clean_p':>12} {'full_p':>12} {'stable?':>8}"
    print(header, flush=True)
    print(f"  {'-'*32} {'-'*10} {'-'*10} {'-'*12} {'-'*12} {'-'*8}", flush=True)

    for cov in covs:
        hr_clean = clean_summary.loc[cov, "exp(coef)"]
        hr_full  = cph.summary.loc[cov, "exp(coef)"]
        p_clean  = clean_summary.loc[cov, "p"]
        p_full   = cph.summary.loc[cov, "p"]
        # Stable if both significant in same direction, or both non-significant
        same_dir = (hr_clean - 1) * (hr_full - 1) > 0
        both_sig = p_clean < 0.05 and p_full < 0.05
        stable   = "YES" if (same_dir and both_sig) else "CHECK"
        print(f"  {cov:<32} {hr_clean:>10.4f} {hr_full:>10.4f} {p_clean:>12.6f} {p_full:>12.6f} {stable:>8}", flush=True)
        rows.append({
            "covariate":    cov,
            "hr_clean":     round(hr_clean, 4),
            "hr_full":      round(hr_full, 4),
            "p_clean":      round(p_clean, 6),
            "p_full":       round(p_full, 6),
            "stable":       stable,
        })

    conc_clean = clean_summary["concordance_index"].iloc[0]
    print(f"\n  Concordance — clean: {conc_clean:.4f}  full: {cph.concordance_index_:.4f}", flush=True)

    cmp_df = pd.DataFrame(rows)
    cmp_df.to_csv(OUT_SENSITIVITY_CMP, index=False)
    print(f"[{ts()}] Saved: {OUT_SENSITIVITY_CMP}", flush=True)

    cp["completed"].append("sensitivity")
    save_checkpoint(cp)

# ── Main ───────────────────────────────────────────────────────────────────────

def main():
    cp = load_checkpoint()
    if cp["completed"]:
        print(f"[{ts()}] Resuming — completed steps: {cp['completed']}", flush=True)

    print(f"[{ts()}] Loading primary_clean.csv ...", flush=True)
    df = pd.read_csv(input_path)
    print(f"[{ts()}] Loaded {len(df):,} rows  ({int(df['event'].sum()):,} events)", flush=True)

    # Join n_maintainers_cat from maintainer diagnostic output
    maint_path = os.path.join(base_dir, "data", "output", "08_maintainer_distribution.csv")
    if os.path.exists(maint_path):
        maint = pd.read_csv(maint_path)
        maint_ok = maint[maint["cache_status"] == "ok"][["downstream_package", "n_maintainers"]].copy()

        def _maint_cat(n):
            if pd.isna(n): return np.nan
            if n <= 1:     return 1  # solo
            if n == 2:     return 2  # two maintainers
            if n <= 5:     return 3  # 3-5 maintainers
            return                4  # 6+

        maint_ok["n_maintainers_cat"] = maint_ok["n_maintainers"].apply(_maint_cat)
        df = df.merge(maint_ok[["downstream_package", "n_maintainers_cat"]],
                      on="downstream_package", how="left")
        n_with = int(df["n_maintainers_cat"].notna().sum())
        print(f"[{ts()}] n_maintainers_cat joined: {n_with:,} rows with values "
              f"({100*n_with/len(df):.1f}%)", flush=True)
    else:
        print(f"[{ts()}] WARNING: 08_maintainer_distribution.csv not found — "
              f"Model D will be skipped", flush=True)

    step_descriptive(df, cp)
    step_km(df, cp)
    step_logrank(df, cp)
    step_cox_a(df, cp)
    step_cox_b(df, cp)
    step_cox_c(df, cp)
    step_cox_d(df, cp)
    step_activity_timeline(df, cp)
    step_sensitivity(cp)

    print(f"\n[{ts()}] All steps complete. Output files:", flush=True)
    for path in [OUT_DESCRIPTIVE, OUT_KM, OUT_LOGRANK, OUT_COX_A, OUT_COX_B,
                 OUT_COX_C, OUT_COX_D, OUT_ACTIVITY_TIMELINE, OUT_SENSITIVITY,
                 OUT_SENSITIVITY_CMP]:
        print(f"  {path}", flush=True)

if __name__ == "__main__":
    main()
