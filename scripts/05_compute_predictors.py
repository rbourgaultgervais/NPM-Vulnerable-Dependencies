"""
05_compute_predictors.py

Computes predictor variables for each (downstream_package, vuln_id) exposure case.

Variables computed:
  constraint_restrictiveness  — ordinal 1-5 based on declared constraint type
                                1=most flexible (*), 5=most restrictive (exact pin)
  n_pre_disclosure_versions   — count of versions published before disclosure date
  is_practice_package         — 1 if n_pre_disclosure_versions == 1
  days_since_last_pre_release — days between last pre-disclosure release and disclosure date
                                (proxy for maintainer activity; lower = more recently active)

Input:  data/processed/exposure_cases.csv
Output: data/processed/predictors.csv
        Columns: downstream_package, vuln_id, constraint_restrictiveness,
                 n_pre_disclosure_versions, is_practice_package,
                 days_since_last_pre_release

Packument variables computed per (downstream_package, disclosure_date) pair.
Each packument read once per package regardless of how many vulns it appears in.

Checkpoint: data/processed/05_checkpoint.json
  Saves processed packages after each batch. Restarts skip completed packages.
"""

import os
import sys
import json
import csv
import re
import threading
from datetime import datetime, date

import pandas as pd

sys.path.insert(0, os.path.dirname(__file__))
import cache

# ── Paths ─────────────────────────────────────────────────────────────────────
base_dir        = os.path.join(os.path.dirname(__file__), "..")
processed_dir   = os.path.join(base_dir, "data", "processed")
npm_cache_dir   = os.path.join(base_dir, "data", "cache", "npm_registry")
output_path     = os.path.join(processed_dir, "predictors.csv")
checkpoint_path = os.path.join(processed_dir, "05_checkpoint.json")

BATCH_SIZE          = 1000
MAX_FILE_BYTES      = 5 * 1024 * 1024   # skip oversized files (same threshold as script 04)
FILE_TIMEOUT_SECS   = 15


# ── Constraint restrictiveness ─────────────────────────────────────────────────

def constraint_restrictiveness(constraint):
    """
    Ordinal 1-5: 1=most flexible, 5=most restrictive.

    1 — * / latest / x     — any version
    2 — >= / > / || / hyphen — range, very flexible
    3 — ^                  — caret, compatible within major
    4 — ~                  — tilde, patch updates only
    5 — exact / =x.x.x     — pinned to a specific version
    """
    if pd.isna(constraint):
        return None
    c = str(constraint).strip()

    if c in ("*", "", "x", "latest"):
        return 1
    if re.match(r"^\d+\.x(\.\d+)?$", c) or re.match(r"^\d+\.\d+\.x$", c):
        return 1                                              # X-range like 1.x or 1.2.x
    if c.startswith(">=") or c.startswith(">"):
        return 2
    if "||" in c:
        return 2
    if " - " in c:
        return 2                                              # hyphen range
    if c.startswith("^"):
        return 3
    if c.startswith("~"):
        return 4
    # Exact: plain version number OR prefixed with =
    if re.match(r"^=?\d+\.\d+", c) and not any(op in c for op in ["^", "~", ">", "<", "||"]):
        return 5
    # Fallback — treat unknown forms as caret-equivalent
    return 3


# ── Packument reading with timeout ────────────────────────────────────────────

def read_packument_with_timeout(cache_file, timeout_secs=FILE_TIMEOUT_SECS):
    result = [None]
    def _read():
        try:
            with open(cache_file, encoding="utf-8") as f:
                result[0] = json.load(f)
        except Exception:
            pass
    t = threading.Thread(target=_read, daemon=True)
    t.start()
    t.join(timeout_secs)
    return result[0]


# ── Per-package packument stats ────────────────────────────────────────────────

def packument_stats(pkg, disclosure_dates):
    """
    Given a package name and a list of disclosure_dates (strings 'YYYY-MM-DD'),
    return a dict keyed by disclosure_date with:
      n_pre_disclosure_versions, days_since_last_pre_release

    Returns None if packument cannot be read.
    """
    safe_key   = pkg.replace("/", "__").replace("@", "AT")
    cache_file = os.path.join(npm_cache_dir, f"{safe_key}.json")

    if not os.path.exists(cache_file):
        return None
    if os.path.getsize(cache_file) > MAX_FILE_BYTES:
        return None

    packument = read_packument_with_timeout(cache_file)
    if packument is None:
        return None

    times = packument.get("time", {})
    # Build list of (version, date_str) excluding metadata keys
    version_dates = [
        (v, t[:10]) for v, t in times.items()
        if v not in ("created", "modified") and len(t) >= 10
    ]

    results = {}
    for disc_date in disclosure_dates:
        pre = [(v, d) for v, d in version_dates if d < disc_date]
        n_pre = len(pre)
        if n_pre == 0:
            days_since = None
        else:
            last_date_str = max(d for _, d in pre)
            disc_dt  = date.fromisoformat(disc_date)
            last_dt  = date.fromisoformat(last_date_str)
            days_since = (disc_dt - last_dt).days
        results[disc_date] = {
            "n_pre_disclosure_versions":   n_pre,
            "days_since_last_pre_release": days_since,
        }
    return results


# ── Checkpoint helpers ─────────────────────────────────────────────────────────

def load_checkpoint():
    if os.path.exists(checkpoint_path):
        with open(checkpoint_path, encoding="utf-8") as f:
            return json.load(f)
    return {"done_packages": []}


def save_checkpoint(done_packages):
    with open(checkpoint_path, "w", encoding="utf-8") as f:
        json.dump({"done_packages": list(done_packages)}, f)


# ── Main ──────────────────────────────────────────────────────────────────────

def main():
    print(f"[{datetime.now().strftime('%H:%M:%S')}] Loading exposure_cases.csv...")
    df = pd.read_csv(os.path.join(processed_dir, "exposure_cases.csv"))
    print(f"  {len(df):,} rows, {df['downstream_package'].nunique():,} unique packages")

    # ── Phase 1: constraint_restrictiveness (no I/O needed) ──────────────────
    print(f"\n[{datetime.now().strftime('%H:%M:%S')}] Computing constraint_restrictiveness...")
    df["constraint_restrictiveness"] = df["declared_constraint"].apply(constraint_restrictiveness)
    cr_dist = df["constraint_restrictiveness"].value_counts().sort_index()
    for score, count in cr_dist.items():
        print(f"  {score}: {count:,}  ({count/len(df)*100:.1f}%)")

    # ── Phase 2: packument-based variables ───────────────────────────────────
    print(f"\n[{datetime.now().strftime('%H:%M:%S')}] Computing packument-based variables...")

    # Build per-package disclosure date lookup
    pkg_to_disc_dates = (
        df.groupby("downstream_package")["disclosure_date"]
        .apply(lambda x: sorted(x.unique().tolist()))
        .to_dict()
    )
    all_packages = sorted(pkg_to_disc_dates.keys())
    print(f"  Packages to process: {len(all_packages):,}")

    checkpoint  = load_checkpoint()
    done_pkgs   = set(checkpoint["done_packages"])
    print(f"  Already done: {len(done_pkgs):,}")

    remaining = [p for p in all_packages if p not in done_pkgs]
    batches   = [remaining[i:i + BATCH_SIZE] for i in range(0, len(remaining), BATCH_SIZE)]
    print(f"  Remaining: {len(remaining):,} packages in {len(batches)} batches\n")

    # Results stored per (pkg, disclosure_date)
    packument_results = {}   # (pkg, disc_date) -> {n_pre..., days_since...}

    # Load already-done results from existing output if present
    if os.path.exists(output_path) and done_pkgs:
        existing = pd.read_csv(output_path)
        for _, row in existing.iterrows():
            key = (row["downstream_package"], row["vuln_id"])
            packument_results[key] = {
                "n_pre_disclosure_versions":   row.get("n_pre_disclosure_versions"),
                "days_since_last_pre_release": row.get("days_since_last_pre_release"),
            }
        print(f"  Loaded {len(packument_results):,} existing rows from output file")

    timeouts  = 0
    missing   = 0

    for batch_idx, batch_pkgs in enumerate(batches):
        ts = datetime.now().strftime("%H:%M:%S")
        print(f"  [{ts}] Batch {batch_idx+1}/{len(batches)} "
              f"({len(batch_pkgs)} packages)...")

        batch_pkg_results = {}  # pkg -> {disc_date -> stats}
        for pkg in batch_pkgs:
            disc_dates = pkg_to_disc_dates[pkg]
            stats = packument_stats(pkg, disc_dates)
            if stats is None:
                # Check if it was a timeout (file exists but didn't read)
                safe_key   = pkg.replace("/", "__").replace("@", "AT")
                cache_file = os.path.join(npm_cache_dir, f"{safe_key}.json")
                if os.path.exists(cache_file):
                    timeouts += 1
                else:
                    missing += 1
                # Fill with None for all disclosure dates
                batch_pkg_results[pkg] = {d: {"n_pre_disclosure_versions": None,
                                              "days_since_last_pre_release": None}
                                          for d in disc_dates}
            else:
                batch_pkg_results[pkg] = stats

        # Store results keyed by (pkg, disc_date)
        disc_date_to_vuln = df.groupby(["downstream_package", "disclosure_date"])["vuln_id"].first().to_dict()
        for pkg, date_stats in batch_pkg_results.items():
            for disc_date, stats in date_stats.items():
                vuln_id = df[(df["downstream_package"] == pkg) &
                             (df["disclosure_date"]    == disc_date)]["vuln_id"].iloc[0]
                packument_results[(pkg, vuln_id)] = stats

        done_pkgs.update(batch_pkgs)
        save_checkpoint(done_pkgs)

    print(f"\n  Timeouts: {timeouts:,}  |  Missing from cache: {missing:,}")

    # ── Phase 3: assemble and write output ───────────────────────────────────
    print(f"\n[{datetime.now().strftime('%H:%M:%S')}] Assembling output...")

    rows = []
    for _, row in df.iterrows():
        pkg     = row["downstream_package"]
        vuln_id = row["vuln_id"]
        key     = (pkg, vuln_id)
        pstats  = packument_results.get(key, {})

        n_pre      = pstats.get("n_pre_disclosure_versions")
        days_since = pstats.get("days_since_last_pre_release")
        is_practice = int(n_pre == 1) if n_pre is not None else None

        rows.append({
            "downstream_package":          pkg,
            "vuln_id":                     vuln_id,
            "constraint_restrictiveness":  row["constraint_restrictiveness"],
            "n_pre_disclosure_versions":   n_pre,
            "is_practice_package":         is_practice,
            "days_since_last_pre_release": days_since,
        })

    out_df = pd.DataFrame(rows)

    print(f"\n=== PREDICTOR SUMMARY ===")
    print(f"Rows: {len(out_df):,}")
    print(f"\nconstraint_restrictiveness:")
    for s, n in out_df["constraint_restrictiveness"].value_counts().sort_index().items():
        print(f"  {s}: {n:,}  ({n/len(out_df)*100:.1f}%)")
    print(f"\nn_pre_disclosure_versions:")
    print(f"  mean:   {out_df['n_pre_disclosure_versions'].mean():.1f}")
    print(f"  median: {out_df['n_pre_disclosure_versions'].median():.0f}")
    print(f"  nulls:  {out_df['n_pre_disclosure_versions'].isna().sum():,}")
    print(f"\nis_practice_package:")
    print(f"  =1 (single-version): {(out_df['is_practice_package']==1).sum():,}  "
          f"({(out_df['is_practice_package']==1).sum()/len(out_df)*100:.1f}%)")
    print(f"\ndays_since_last_pre_release:")
    print(f"  mean:   {out_df['days_since_last_pre_release'].mean():.0f}")
    print(f"  median: {out_df['days_since_last_pre_release'].median():.0f}")
    print(f"  nulls:  {out_df['days_since_last_pre_release'].isna().sum():,}")

    out_df.to_csv(output_path, index=False)
    print(f"\n[{datetime.now().strftime('%H:%M:%S')}] Saved to {output_path}")


if __name__ == "__main__":
    main()
