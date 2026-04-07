"""
06_build_datasets.py

Joins exposure_cases.csv + predictors.csv + malicious_flags.csv and writes
four analysis-ready output datasets.

Exclusions applied to ALL four datasets:
  - Rows where any predictor is null (903 rows — script 05 packument timeouts)
  - Rows for blacklisted packages (96 packages — oversized/hanging packuments)
    Identified as rows present in exposure_cases.csv but absent from predictors.csv

Additional exclusions for clean datasets:
  - is_malicious = 1
  - is_compromised = 1
  - is_practice_package = 1

Dataset definitions:
  primary_clean   disclosures 2018-01-01 to 2024-03-20  malicious/practice excluded  main analysis
  primary_full    disclosures 2018-01-01 to 2024-03-20  malicious/practice flagged   sensitivity check 1
  extended_clean  disclosures 2018-01-01 to 2025-12-31  malicious/practice excluded  sensitivity check 2
  extended_full   disclosures 2018-01-01 to 2025-12-31  malicious/practice flagged   sensitivity check 3

Static columns added (hardcoded lookups — no API calls):
  severity              MODERATE / HIGH / CRITICAL from OSV cache
  days_to_fix_available days from disclosure to fixed version publication, floored at 0

Checkpoint: data/processed/06_checkpoint.json
  Records which output files have been written. On resume, skips already-written datasets.

Inputs:
  data/processed/exposure_cases.csv
  data/processed/predictors.csv
  data/processed/malicious_flags.csv

Outputs:
  data/processed/primary_clean.csv
  data/processed/primary_full.csv
  data/processed/extended_clean.csv
  data/processed/extended_full.csv
"""

import os
import sys
import json
from datetime import datetime

import pandas as pd

# ── Paths ──────────────────────────────────────────────────────────────────────
base_dir      = os.path.join(os.path.dirname(__file__), "..")
processed_dir = os.path.join(base_dir, "data", "processed")

exposure_path  = os.path.join(processed_dir, "exposure_cases.csv")
predictors_path = os.path.join(processed_dir, "predictors.csv")
malicious_path  = os.path.join(processed_dir, "malicious_flags.csv")
checkpoint_path = os.path.join(processed_dir, "06_checkpoint.json")

OUTPUT_FILES = {
    "primary_clean":  os.path.join(processed_dir, "primary_clean.csv"),
    "primary_full":   os.path.join(processed_dir, "primary_full.csv"),
    "extended_clean": os.path.join(processed_dir, "extended_clean.csv"),
    "extended_full":  os.path.join(processed_dir, "extended_full.csv"),
}

# ── Static lookups (hardcoded from OSV cache + npm registry packument cache) ───

SEVERITY = {
    "GHSA-4w2v-q235-vp99": "MODERATE",
    "GHSA-8hfj-j24r-96c4": "HIGH",
    "GHSA-c2qf-rxjj-qqgw": "HIGH",
    "GHSA-cf4h-3jhx-xvhq": "CRITICAL",
    "GHSA-cph5-m8f7-6c5x": "HIGH",
    "GHSA-vh95-rmgr-6w4m": "MODERATE",
    "GHSA-wc69-rhjr-hc9g": "HIGH",
    "GHSA-xvch-5gv4-984h": "CRITICAL",
}

# Days from disclosure date to fixed upstream version publication, floored at 0.
# Negative raw values (fix pre-dates disclosure) are set to 0.
DAYS_TO_FIX_AVAILABLE = {
    "GHSA-4w2v-q235-vp99": 0,    # fix published 13 days before disclosure
    "GHSA-8hfj-j24r-96c4": 0,    # fix published 1 day before disclosure
    "GHSA-c2qf-rxjj-qqgw": 19,   # fix published 19 days after disclosure
    "GHSA-cf4h-3jhx-xvhq": 0,    # fix published 52 days before disclosure
    "GHSA-cph5-m8f7-6c5x": 3,    # fix published 3 days after disclosure
    "GHSA-vh95-rmgr-6w4m": 0,    # fix published 24 days before disclosure
    "GHSA-wc69-rhjr-hc9g": 0,    # fix published same day as disclosure
    "GHSA-xvch-5gv4-984h": 344,  # fix published 344 days after disclosure
}

# ── Helpers ────────────────────────────────────────────────────────────────────

def ts():
    return datetime.now().strftime("%H:%M:%S")

def load_checkpoint():
    if os.path.exists(checkpoint_path):
        with open(checkpoint_path) as f:
            return json.load(f)
    return {"written": []}

def save_checkpoint(checkpoint):
    with open(checkpoint_path, "w") as f:
        json.dump(checkpoint, f, indent=2)

# ── Main ───────────────────────────────────────────────────────────────────────

def main():
    checkpoint = load_checkpoint()
    already_written = set(checkpoint["written"])

    if already_written:
        print(f"[{ts()}] Resuming — already written: {sorted(already_written)}")

    # ── Load inputs ────────────────────────────────────────────────────────────
    print(f"[{ts()}] Loading exposure_cases.csv ...", flush=True)
    exposure = pd.read_csv(exposure_path, parse_dates=["disclosure_date", "pre_disclosure_date", "first_safe_date"])
    print(f"[{ts()}] Loaded {len(exposure):,} rows from exposure_cases.csv", flush=True)

    print(f"[{ts()}] Loading predictors.csv ...", flush=True)
    predictors = pd.read_csv(predictors_path)
    print(f"[{ts()}] Loaded {len(predictors):,} rows from predictors.csv", flush=True)

    print(f"[{ts()}] Loading malicious_flags.csv ...", flush=True)
    malicious = pd.read_csv(malicious_path)
    # Keep only the flag columns — drop mal_vuln_ids (not needed in output)
    malicious = malicious[["downstream_package", "is_malicious", "is_compromised"]]
    print(f"[{ts()}] Loaded {len(malicious):,} rows from malicious_flags.csv", flush=True)

    # ── Join ───────────────────────────────────────────────────────────────────
    print(f"[{ts()}] Joining tables ...", flush=True)

    # Left join predictors — rows missing from predictors are null-predictor cases
    df = exposure.merge(predictors, on=["downstream_package", "vuln_id"], how="left")

    # Left join malicious flags — unmatched packages get 0 (not flagged)
    df = df.merge(malicious, on="downstream_package", how="left")
    df["is_malicious"]   = df["is_malicious"].fillna(0).astype(int)
    df["is_compromised"] = df["is_compromised"].fillna(0).astype(int)

    print(f"[{ts()}] Joined dataset: {len(df):,} rows", flush=True)

    # ── Deduplicate ────────────────────────────────────────────────────────────
    # exposure_cases.csv contains 2 identical duplicate rows for (con, GHSA-c2qf-rxjj-qqgw)
    # originating from script 04. Drop exact duplicates before proceeding.
    n_before = len(df)
    df = df.drop_duplicates(subset=["downstream_package", "vuln_id"], keep="first")
    n_dropped = n_before - len(df)
    if n_dropped:
        print(f"[{ts()}] Dropped {n_dropped} duplicate (downstream_package, vuln_id) rows", flush=True)

    # ── Add static columns ─────────────────────────────────────────────────────
    print(f"[{ts()}] Adding severity and days_to_fix_available ...", flush=True)
    df["severity"]              = df["vuln_id"].map(SEVERITY)
    df["days_to_fix_available"] = df["vuln_id"].map(DAYS_TO_FIX_AVAILABLE)

    # ── Universal exclusions ───────────────────────────────────────────────────
    print(f"[{ts()}] Applying universal exclusions ...", flush=True)

    # Null predictor rows (script 05 packument timeouts)
    null_mask = df["n_pre_disclosure_versions"].isna() | df["days_since_last_pre_release"].isna()
    n_null = null_mask.sum()
    df = df[~null_mask].copy()
    print(f"[{ts()}]   Removed {n_null:,} null-predictor rows (script 05 timeouts)", flush=True)

    # Blacklisted packages (oversized/hanging packuments — predictor rows were never written,
    # but exposure rows exist; already caught by null predictor check above)
    # Log for confirmation:
    print(f"[{ts()}]   Blacklisted packages excluded via null-predictor filter (same rows)", flush=True)

    print(f"[{ts()}] After universal exclusions: {len(df):,} rows", flush=True)

    # ── Define output datasets ─────────────────────────────────────────────────
    PRIMARY_START   = "2018-01-01"
    PRIMARY_END     = "2024-03-20"
    EXTENDED_END    = "2025-12-31"

    primary_mask  = (df["disclosure_date"] >= PRIMARY_START) & (df["disclosure_date"] <= PRIMARY_END)
    extended_mask = (df["disclosure_date"] >= PRIMARY_START) & (df["disclosure_date"] <= EXTENDED_END)
    clean_mask    = (df["is_malicious"] == 0) & (df["is_compromised"] == 0) & (df["is_practice_package"] == 0)

    datasets = {
        "primary_clean":  df[primary_mask  & clean_mask],
        "primary_full":   df[primary_mask],
        "extended_clean": df[extended_mask & clean_mask],
        "extended_full":  df[extended_mask],
    }

    # ── Column order for output ────────────────────────────────────────────────
    OUTPUT_COLUMNS = [
        # Identifiers
        "vuln_id", "upstream_package", "downstream_package", "disclosure_date",
        # Outcome
        "survival_time_days", "event", "safe_release_mechanism",
        # Survival detail
        "first_safe_version", "first_safe_date",
        # Main predictors
        "semver_compatible", "constraint_restrictiveness",
        "days_since_last_pre_release", "n_pre_disclosure_versions",
        # Controls
        "severity", "days_to_fix_available",
        # Flags (retained for reference in all datasets)
        "is_malicious", "is_compromised", "is_practice_package",
        # Supporting fields
        "pre_disclosure_version", "pre_disclosure_date",
        "declared_constraint", "last_vuln_version", "fixed_version",
    ]

    # ── Write datasets ─────────────────────────────────────────────────────────
    for name, data in datasets.items():
        if name in already_written:
            print(f"[{ts()}] Skipping {name} (already written)", flush=True)
            continue

        print(f"[{ts()}] Writing {name}: {len(data):,} rows ...", flush=True)
        out_path = OUTPUT_FILES[name]
        data[OUTPUT_COLUMNS].to_csv(out_path, index=False)
        print(f"[{ts()}] Written: {out_path}", flush=True)

        checkpoint["written"].append(name)
        save_checkpoint(checkpoint)

    # ── Summary ────────────────────────────────────────────────────────────────
    print(f"\n[{ts()}] Done. Dataset summary:", flush=True)
    for name, data in datasets.items():
        events     = data["event"].sum()
        total      = len(data)
        event_pct  = 100 * events / total if total > 0 else 0
        print(f"  {name:<20} {total:>8,} rows   {int(events):>6,} events ({event_pct:.1f}%)", flush=True)

if __name__ == "__main__":
    main()
