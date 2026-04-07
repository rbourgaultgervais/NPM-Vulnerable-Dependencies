"""
12_transitive_phase2.py

Phase 2 of the transitive exposure pipeline — B safe release detection.

For each exposed (B, vuln_id) pair from Phase 1:
  1. Fetch B's full packument.
  2. Scan B's post-disclosure versions chronologically:
       a. X absent from B.dependencies  → x_dependency_removed (safe release)
       b. B's constraint on X allows any X version published on or after x_safe_date
          → constraint_allows_safe_x (safe release)
  3. If no safe release found by DATA_COLLECTION_DATE → right-censored.

Also computes predictor variables per (B, vuln_id) from B's packument:
  - n_pre_disclosure_versions  : B versions published before disclosure
  - days_since_last_pre_release: days from B's last pre-disclosure release to disclosure
  - is_practice_package        : 1 if n_pre_disclosure_versions == 1
  - downstream_package_activity: post-disclosure B versions in first 12 months
  - constraint_restrictiveness : ordinal 1–5 on B's declared constraint on X (from Phase 1)

Preloads X version date maps from the npm_registry cache at startup (sequential,
~1,661 unique X packages). These are needed for the constraint_allows_safe_x check.

Batching and checkpointing:
  - Processes B packages sequentially (avoids Windows Defender conflicts on cache reads).
  - Within each batch, parallel-fetches all uncached B packuments (20 workers) first.
  - Checkpoint saved to 12_checkpoint.csv every CHECKPOINT_INTERVAL packages processed.
  - Progress printed with timestamps every PROGRESS_INTERVAL packages.
  - On restart, loads checkpoint and skips completed B packages.

Input:
  data/processed/transitive_exposure_pairs.csv   (Phase 1 output)

Output:
  data/processed/transitive_cases.csv            (final dataset)
  data/processed/12_checkpoint.csv               (incremental checkpoint, deleted on success)
  data/output/12_transitive_phase2_<date>.txt    (run summary)
"""

import os
import sys
import re
import threading
from datetime import date, datetime, timedelta
from concurrent.futures import ThreadPoolExecutor, as_completed

import requests
import pandas as pd

sys.path.insert(0, os.path.dirname(__file__))
import cache
import semver_utils

# ── Constants ──────────────────────────────────────────────────────────────────
NPM_PACKUMENT_URL    = "https://registry.npmjs.org/{package}"
DATA_COLLECTION_DATE = date(2026, 3, 20)
MAX_WORKERS          = 20
BATCH_SIZE           = 2000     # packages fetched in parallel per round
CHECKPOINT_INTERVAL  = 500      # save checkpoint after this many packages processed
PROGRESS_INTERVAL    = 100      # print progress line after this many packages
MAX_PACKUMENT_BYTES  = 5 * 1024 * 1024   # 5 MB — skip oversized (same as scripts 04, 10)
FETCH_TIMEOUT_SECS   = 15

PILOT_CANDIDATES = [
    {"vuln_id": "GHSA-cph5-m8f7-6c5x", "package": "axios",      "disclosure_date": "2021-09-01", "last_vuln_version": "0.21.1", "fixed_version": "0.21.2"},
    {"vuln_id": "GHSA-8hfj-j24r-96c4", "package": "moment",     "disclosure_date": "2022-04-04", "last_vuln_version": "2.29.1", "fixed_version": "2.29.2"},
    {"vuln_id": "GHSA-xvch-5gv4-984h", "package": "minimist",   "disclosure_date": "2022-03-18", "last_vuln_version": "1.2.5",  "fixed_version": "1.2.6"},
    {"vuln_id": "GHSA-4w2v-q235-vp99", "package": "axios",      "disclosure_date": "2021-01-04", "last_vuln_version": "0.21.0", "fixed_version": "0.21.1"},
    {"vuln_id": "GHSA-wc69-rhjr-hc9g", "package": "moment",     "disclosure_date": "2022-07-06", "last_vuln_version": "2.29.3", "fixed_version": "2.29.4"},
    {"vuln_id": "GHSA-c2qf-rxjj-qqgw", "package": "semver",     "disclosure_date": "2023-06-21", "last_vuln_version": "7.5.1",  "fixed_version": "7.5.2"},
    {"vuln_id": "GHSA-cf4h-3jhx-xvhq", "package": "underscore", "disclosure_date": "2021-05-06", "last_vuln_version": "1.12.0", "fixed_version": "1.12.1"},
    {"vuln_id": "GHSA-vh95-rmgr-6w4m", "package": "minimist",   "disclosure_date": "2020-04-03", "last_vuln_version": "1.2.2",  "fixed_version": "1.2.3"},
]

# Fix availability lag (upstream), same hardcoded values as primary study (decisions_locked.md)
DAYS_TO_FIX_AVAILABLE = {
    "GHSA-4w2v-q235-vp99": 0,
    "GHSA-8hfj-j24r-96c4": 0,
    "GHSA-c2qf-rxjj-qqgw": 19,
    "GHSA-cf4h-3jhx-xvhq": 0,
    "GHSA-cph5-m8f7-6c5x": 3,
    "GHSA-vh95-rmgr-6w4m": 0,
    "GHSA-wc69-rhjr-hc9g": 0,
    "GHSA-xvch-5gv4-984h": 344,
}

# ── Paths ──────────────────────────────────────────────────────────────────────
base_dir        = os.path.join(os.path.dirname(__file__), "..")
processed_dir   = os.path.join(base_dir, "data", "processed")
output_dir      = os.path.join(base_dir, "data", "output")
npm_cache_dir   = os.path.join(base_dir, "data", "cache", "npm_registry")
os.makedirs(processed_dir, exist_ok=True)
os.makedirs(output_dir,    exist_ok=True)

date_str        = datetime.now().strftime("%Y-%m-%d")
output_path     = os.path.join(output_dir,    f"12_transitive_phase2_{date_str}.txt")
checkpoint_path = os.path.join(processed_dir, "12_checkpoint.csv")
out_csv         = os.path.join(processed_dir, "transitive_cases.csv")

OUTPUT_COLS = [
    "vuln_id", "upstream_package", "disclosure_date", "last_vuln_version", "fixed_version",
    "downstream_package", "pre_disclosure_version", "pre_disclosure_date",
    "intermediate_package", "minimum_depth",
    "constraint_on_x", "semver_compatible_transitive", "x_safe_date",
    "first_safe_version", "first_safe_date", "safe_release_mechanism",
    "event", "survival_time_days",
    "days_to_fix_available",
    "constraint_restrictiveness",
    "n_pre_disclosure_versions", "days_since_last_pre_release",
    "is_practice_package", "downstream_package_activity",
]

lines = []
def p(text=""):
    print(text)
    lines.append(str(text))

def ts():
    return datetime.now().strftime("%H:%M:%S")


# ── npm registry helpers ───────────────────────────────────────────────────────

def fetch_packument(package):
    """Fetch full packument. Returns parsed JSON or None."""
    data = cache.get("npm_registry", package)
    if data is not None:
        return data if not data.get("_not_found") else None
    try:
        r = requests.get(NPM_PACKUMENT_URL.format(package=package), timeout=15)
        if r.status_code == 200:
            data = r.json()
            cache.set("npm_registry", package, data)
            return data
        if r.status_code == 404:
            cache.set("npm_registry", package, {"_not_found": True})
    except Exception:
        pass
    return None


def fetch_packument_with_timeout(package, timeout_secs=FETCH_TIMEOUT_SECS):
    """Fetch with thread-based timeout."""
    result = [None]
    def _fetch():
        result[0] = fetch_packument(package)
    t = threading.Thread(target=_fetch, daemon=True)
    t.start()
    t.join(timeout_secs)
    return result[0]


def parse_npm_date(date_str):
    if not date_str:
        return None
    try:
        return datetime.fromisoformat(date_str.replace("Z", "+00:00")).date()
    except Exception:
        try:
            return datetime.strptime(date_str[:10], "%Y-%m-%d").date()
        except Exception:
            return None


def is_oversized(package):
    """True if the cached packument file exceeds MAX_PACKUMENT_BYTES."""
    safe_key   = package.replace("/", "__").replace("@", "AT")
    cache_file = os.path.join(npm_cache_dir, f"{safe_key}.json")
    return os.path.exists(cache_file) and os.path.getsize(cache_file) > MAX_PACKUMENT_BYTES


def is_cached(package):
    """True if packument is already in the npm_registry cache."""
    safe_key   = package.replace("/", "__").replace("@", "AT")
    cache_file = os.path.join(npm_cache_dir, f"{safe_key}.json")
    return os.path.exists(cache_file)


# ── Constraint restrictiveness (same scale as script 05) ─────────────────────

def constraint_restrictiveness(constraint):
    """Ordinal 1–5: 1=most flexible (*), 5=most restrictive (exact pin)."""
    if not constraint or pd.isna(constraint):
        return None
    c = str(constraint).strip()
    if c in ("*", "", "x", "latest"):
        return 1
    if re.match(r"^\d+\.x(\.\d+)?$", c) or re.match(r"^\d+\.\d+\.x$", c):
        return 1
    if c.startswith(">=") or c.startswith(">"):
        return 2
    if "||" in c:
        return 2
    if " - " in c:
        return 2
    if c.startswith("^"):
        return 3
    if c.startswith("~"):
        return 4
    if re.match(r"^=?\d+\.\d+", c) and not any(op in c for op in ["^", "~", ">", "<", "||"]):
        return 5
    return 3   # fallback — treat unknown forms as caret-equivalent


# ── X version date maps ────────────────────────────────────────────────────────

def load_x_versions_from_cache(x_pkg):
    """Load X's packument from npm_registry cache. Returns {version: date} or {}."""
    data = cache.get("npm_registry", x_pkg)
    if not data or data.get("_not_found"):
        return {}
    time_map = data.get("time", {})
    result   = {}
    for v, t_str in time_map.items():
        if v in ("created", "modified"):
            continue
        d = parse_npm_date(t_str)
        if d:
            result[v] = d
    return result


def preload_x_version_maps(unique_x_packages):
    """Sequential load of X version maps from cache."""
    p(f"[{ts()}] Preloading X version maps from cache ({len(unique_x_packages):,} packages) ...")
    x_version_maps = {}
    missing = 0
    for x_pkg in unique_x_packages:
        vmap = load_x_versions_from_cache(x_pkg)
        x_version_maps[x_pkg] = vmap
        if not vmap:
            missing += 1
    p(f"  Loaded: {len(x_version_maps) - missing:,}  |  Not in cache: {missing:,}")
    p()
    return x_version_maps


# ── Core: B safe release detection ────────────────────────────────────────────

def find_b_safe_release(packument, x_pkg, x_safe_date_str, x_versions, disclosure_date):
    """
    Scan B's post-disclosure versions chronologically.
    Returns (version, date, mechanism) for first safe release, or (None, None, None).

    Safe release criteria:
      x_dependency_removed   : X absent from B's dependencies.
      constraint_allows_safe_x: B's constraint on X allows any X version with
                                  pub_date >= x_safe_date.
    """
    if x_safe_date_str and x_safe_date_str not in ("", "PRE_DISCLOSURE"):
        try:
            x_safe_date = date.fromisoformat(x_safe_date_str)
        except Exception:
            x_safe_date = None
    else:
        x_safe_date = None   # X never remediated — only dependency_removed applies

    time_map      = packument.get("time", {})
    versions_meta = packument.get("versions", {})

    post_versions = []
    for v, t_str in time_map.items():
        if v in ("created", "modified"):
            continue
        d = parse_npm_date(t_str)
        if d and d >= disclosure_date:
            post_versions.append((v, d))

    post_versions.sort(key=lambda x: x[1])

    for version, pub_date in post_versions:
        if pub_date > DATA_COLLECTION_DATE:
            break
        meta = versions_meta.get(version)
        if meta is None:
            continue
        deps = meta.get("dependencies", {})

        if x_pkg not in deps:
            return version, pub_date, "x_dependency_removed"

        if x_safe_date is not None and x_versions:
            constraint = deps[x_pkg]
            for x_ver, x_pub_date in x_versions.items():
                if x_pub_date >= x_safe_date and semver_utils.satisfies_constraint(x_ver, constraint):
                    return version, pub_date, "constraint_allows_safe_x"

    return None, None, None


# ── B predictor variables ─────────────────────────────────────────────────────

def compute_b_predictors(packument, disclosure_date):
    """
    Returns dict with predictor variables, keyed by disclosure_date (varies per vuln).
    n_pre_disclosure_versions, days_since_last_pre_release, is_practice_package,
    downstream_package_activity.
    """
    time_map   = packument.get("time", {})
    pre_dates  = []
    post_12m   = []
    cutoff_12m = disclosure_date + timedelta(days=365)

    for v, t_str in time_map.items():
        if v in ("created", "modified"):
            continue
        d = parse_npm_date(t_str)
        if d is None:
            continue
        if d < disclosure_date:
            pre_dates.append(d)
        elif d <= cutoff_12m:
            post_12m.append(d)

    n_pre = len(pre_dates)

    if n_pre == 0:
        days_since  = None
        is_practice = None
    else:
        last_pre    = max(pre_dates)
        days_since  = (disclosure_date - last_pre).days
        is_practice = 1 if n_pre == 1 else 0

    return {
        "n_pre_disclosure_versions":   n_pre if n_pre > 0 else None,
        "days_since_last_pre_release": days_since,
        "is_practice_package":         is_practice,
        "downstream_package_activity": len(post_12m),
    }


# ── Parallel batch fetch ───────────────────────────────────────────────────────

def parallel_fetch_batch(packages_to_fetch):
    """Fetch packuments for a list of uncached packages concurrently."""
    if not packages_to_fetch:
        return
    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
        futures = {executor.submit(fetch_packument_with_timeout, pkg): pkg
                   for pkg in packages_to_fetch}
        done = 0
        for future in as_completed(futures):
            try:
                future.result()
            except Exception:
                pass
            done += 1
            if done % 200 == 0:
                p(f"  [{ts()}] Fetching ... {done:,}/{len(packages_to_fetch):,} done")


# ── Make a right-censored row (packument unavailable or oversized) ─────────────

def make_censored_row(row, vid, disc_date):
    return {
        "vuln_id":                     vid,
        "upstream_package":            row["upstream_package"],
        "disclosure_date":             row["disclosure_date"],
        "last_vuln_version":           row["last_vuln_version"],
        "fixed_version":               row["fixed_version"],
        "downstream_package":          row["downstream_package"],
        "pre_disclosure_version":      row["pre_disclosure_version"],
        "pre_disclosure_date":         row["pre_disclosure_date"],
        "intermediate_package":        row["intermediate_package"],
        "minimum_depth":               row["minimum_depth"],
        "constraint_on_x":             row["constraint_on_x"],
        "semver_compatible_transitive": row["semver_compatible_transitive"],
        "x_safe_date":                 str(row["x_safe_date"]) if pd.notna(row["x_safe_date"]) else "",
        "first_safe_version":          None,
        "first_safe_date":             None,
        "safe_release_mechanism":      None,
        "event":                       0,
        "survival_time_days":          (DATA_COLLECTION_DATE - disc_date).days,
        "days_to_fix_available":       DAYS_TO_FIX_AVAILABLE[vid],
        "constraint_restrictiveness":  constraint_restrictiveness(row["constraint_on_x"]),
        "n_pre_disclosure_versions":   None,
        "days_since_last_pre_release": None,
        "is_practice_package":         None,
        "downstream_package_activity": None,
    }


# ── Main ───────────────────────────────────────────────────────────────────────

def main():
    disclosure_by_vuln = {c["vuln_id"]: date.fromisoformat(c["disclosure_date"])
                          for c in PILOT_CANDIDATES}

    # ── Load Phase 1 output ────────────────────────────────────────────────────
    p(f"[{ts()}] Loading transitive_exposure_pairs.csv ...")
    pairs_df = pd.read_csv(os.path.join(processed_dir, "transitive_exposure_pairs.csv"))
    p(f"  Total exposed pairs: {len(pairs_df):,}")
    p(f"  Unique B packages:   {pairs_df['downstream_package'].nunique():,}")
    p()

    # ── Preload X version date maps ────────────────────────────────────────────
    unique_x       = pairs_df["intermediate_package"].unique().tolist()
    x_version_maps = preload_x_version_maps(unique_x)

    # ── Group pairs by B package ───────────────────────────────────────────────
    grouped    = pairs_df.groupby("downstream_package")
    all_b_pkgs = list(grouped.groups.keys())

    # ── Resume from checkpoint ────────────────────────────────────────────────
    completed_b  = set()
    all_rows     = []
    n_oversized  = 0
    n_fetch_fail = 0

    if os.path.exists(checkpoint_path):
        ckpt = pd.read_csv(checkpoint_path)
        all_rows    = ckpt.to_dict("records")
        completed_b = set(ckpt["downstream_package"].unique())
        p(f"[{ts()}] Checkpoint found: {len(completed_b):,} B packages already processed "
          f"({len(all_rows):,} rows) — resuming.")
        p()

    remaining_b = [b for b in all_b_pkgs if b not in completed_b]
    total       = len(remaining_b)
    p(f"[{ts()}] B packages remaining: {total:,} of {len(all_b_pkgs):,}")
    p()

    # ── Process in batches ────────────────────────────────────────────────────
    global_done = 0
    start_time  = datetime.now()

    for batch_start in range(0, total, BATCH_SIZE):
        batch_pkgs = remaining_b[batch_start : batch_start + BATCH_SIZE]

        # Identify uncached packages in this batch (skip oversized)
        uncached = [b for b in batch_pkgs
                    if not is_oversized(b) and not is_cached(b)]

        p(f"[{ts()}] Batch {batch_start // BATCH_SIZE + 1}: "
          f"{len(batch_pkgs):,} packages — "
          f"fetching {len(uncached):,} uncached ...")

        # Parallel-fetch uncached
        parallel_fetch_batch(uncached)

        p(f"[{ts()}] Fetching done. Processing sequentially ...")

        # Sequential processing
        for i, b_pkg in enumerate(batch_pkgs):
            global_done += 1

            if is_oversized(b_pkg):
                n_oversized += 1
                for _, row in grouped.get_group(b_pkg).iterrows():
                    all_rows.append(make_censored_row(row, row["vuln_id"],
                                                       disclosure_by_vuln[row["vuln_id"]]))
            else:
                packument = cache.get("npm_registry", b_pkg)
                if packument and packument.get("_not_found"):
                    packument = None

                if packument is None:
                    n_fetch_fail += 1
                    for _, row in grouped.get_group(b_pkg).iterrows():
                        all_rows.append(make_censored_row(row, row["vuln_id"],
                                                           disclosure_by_vuln[row["vuln_id"]]))
                else:
                    for _, row in grouped.get_group(b_pkg).iterrows():
                        vid        = row["vuln_id"]
                        disc_date  = disclosure_by_vuln[vid]
                        x_pkg      = row["intermediate_package"]
                        x_safe_str = str(row["x_safe_date"]) if pd.notna(row["x_safe_date"]) else ""
                        x_versions = x_version_maps.get(x_pkg, {})
                        constraint = row["constraint_on_x"]

                        safe_ver, safe_dt, mechanism = find_b_safe_release(
                            packument, x_pkg, x_safe_str, x_versions, disc_date
                        )

                        preds = compute_b_predictors(packument, disc_date)

                        event    = 1 if safe_dt else 0
                        survival = ((safe_dt - disc_date).days if safe_dt
                                    else (DATA_COLLECTION_DATE - disc_date).days)

                        all_rows.append({
                            "vuln_id":                     vid,
                            "upstream_package":            row["upstream_package"],
                            "disclosure_date":             row["disclosure_date"],
                            "last_vuln_version":           row["last_vuln_version"],
                            "fixed_version":               row["fixed_version"],
                            "downstream_package":          b_pkg,
                            "pre_disclosure_version":      row["pre_disclosure_version"],
                            "pre_disclosure_date":         row["pre_disclosure_date"],
                            "intermediate_package":        x_pkg,
                            "minimum_depth":               row["minimum_depth"],
                            "constraint_on_x":             constraint,
                            "semver_compatible_transitive": row["semver_compatible_transitive"],
                            "x_safe_date":                 x_safe_str,
                            "first_safe_version":          safe_ver,
                            "first_safe_date":             safe_dt.isoformat() if safe_dt else None,
                            "safe_release_mechanism":      mechanism,
                            "event":                       event,
                            "survival_time_days":          survival,
                            "days_to_fix_available":       DAYS_TO_FIX_AVAILABLE[vid],
                            "constraint_restrictiveness":  constraint_restrictiveness(constraint),
                            "n_pre_disclosure_versions":   preds["n_pre_disclosure_versions"],
                            "days_since_last_pre_release": preds["days_since_last_pre_release"],
                            "is_practice_package":         preds["is_practice_package"],
                            "downstream_package_activity": preds["downstream_package_activity"],
                        })

            # Progress print
            if global_done % PROGRESS_INTERVAL == 0:
                elapsed = (datetime.now() - start_time).total_seconds()
                rate    = global_done / elapsed if elapsed > 0 else 0
                total_rows_so_far = len(all_rows)
                p(f"  [{ts()}] {global_done:,}/{total:,} packages "
                  f"({rate:.1f}/sec) — {total_rows_so_far:,} rows")

            # Checkpoint save
            if global_done % CHECKPOINT_INTERVAL == 0:
                pd.DataFrame(all_rows)[OUTPUT_COLS].to_csv(checkpoint_path, index=False)
                p(f"  [{ts()}] Checkpoint saved ({global_done:,} packages, {len(all_rows):,} rows)")

        p()

    # Final checkpoint save before writing output
    pd.DataFrame(all_rows)[OUTPUT_COLS].to_csv(checkpoint_path, index=False)

    # ── Write final output ────────────────────────────────────────────────────
    out_df = pd.DataFrame(all_rows)[OUTPUT_COLS]
    out_df.to_csv(out_csv, index=False)

    if os.path.exists(checkpoint_path):
        os.remove(checkpoint_path)

    # ── Summary ───────────────────────────────────────────────────────────────
    total_elapsed = (datetime.now() - start_time).total_seconds()
    p("=" * 60)
    p("PHASE 2 COMPLETE")
    p("=" * 60)
    p(f"Total rows:          {len(out_df):,}")
    p(f"Events (event=1):    {out_df['event'].sum():,} ({out_df['event'].mean()*100:.1f}%)")
    p(f"Censored (event=0):  {(out_df['event'] == 0).sum():,}")
    p(f"Oversized packuments (censored): {n_oversized:,}")
    p(f"Fetch failures (censored):       {n_fetch_fail:,}")
    p(f"Elapsed: {total_elapsed/60:.1f} min")
    p()

    p("By vulnerability:")
    for vid in sorted(out_df["vuln_id"].unique()):
        sub      = out_df[out_df["vuln_id"] == vid]
        upstream = sub["upstream_package"].iloc[0]
        ev       = sub["event"].sum()
        pct      = ev / len(sub) * 100
        med_event = (sub.loc[sub["event"] == 1, "survival_time_days"].median()
                     if ev > 0 else float("nan"))
        p(f"  {vid} ({upstream}): {len(sub):,} cases, "
          f"{ev:,} events ({pct:.1f}%), "
          f"median event time {med_event:.0f} days")

    p()
    p("Safe release mechanisms (events only):")
    events = out_df[out_df["event"] == 1]
    if len(events) > 0:
        for mech, cnt in events["safe_release_mechanism"].value_counts().items():
            p(f"  {mech}: {cnt:,} ({cnt/len(events)*100:.1f}%)")
    else:
        p("  (no events)")

    p()
    p("semver_compatible_transitive event rates:")
    for sc_val in [0, 1]:
        sub = out_df[out_df["semver_compatible_transitive"] == sc_val]
        if len(sub) > 0:
            p(f"  semver_compatible_transitive={sc_val}: "
              f"{len(sub):,} cases, {sub['event'].mean()*100:.1f}% event rate")

    p()
    p(f"Output saved: {out_csv}")

    with open(output_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))
    print(f"\nRun summary saved: {output_path}")


if __name__ == "__main__":
    main()
