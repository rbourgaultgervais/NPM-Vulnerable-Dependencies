"""
04_check_exposure.py

For each downstream package identified by script 03, determines:
  1. Whether the package was actually exposed at the time of disclosure
     (declared constraint intersects the vulnerable upstream version range).
  2. If exposed: when — if ever — it first released a safe version after disclosure.

Two-phase approach:
  Phase 1 — Exposure check (specific version endpoint, small responses):
    Fetch the pre_disclosure_latest version's package.json from the npm registry.
    Extract the declared constraint from the dependencies field.
    Check if the constraint allows any vulnerable upstream version.
    Discard non-exposed packages immediately.

  Phase 2 — Safe release detection (full packument, exposed packages only):
    Fetch the full packument for each exposed package (all versions + dates).
    Scan all versions published after disclosure — including versions absent from
    BigQuery (which would indicate "dependency removed" — also a safe release).
    Record first safe version and mechanism (constraint_updated | dependency_removed).

    Phase 2 is batched (BATCH_SIZE packages at a time) with incremental checkpointing.
    A per-batch timeout (BATCH_TIMEOUT seconds) abandons any hanging network fetches
    and marks those packages as failed. Persistently failing packages are written to
    phase2_blacklist.txt and skipped on future runs.

Output: data/processed/exposure_cases.csv
Columns:
  vuln_id, upstream_package, disclosure_date, last_vuln_version, fixed_version,
  downstream_package, pre_disclosure_version, pre_disclosure_date,
  declared_constraint, semver_compatible,
  first_safe_version, first_safe_date, safe_release_mechanism,
  event, survival_time_days
"""

import os
import sys
import glob
import threading
import requests
import pandas as pd
from datetime import date, datetime, timezone
from concurrent.futures import ThreadPoolExecutor, as_completed, TimeoutError as FuturesTimeoutError

sys.path.insert(0, os.path.dirname(__file__))
import cache
import semver_utils

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

NPM_VERSION_URL   = "https://registry.npmjs.org/{package}/{version}"
NPM_PACKUMENT_URL = "https://registry.npmjs.org/{package}"
DATA_COLLECTION_DATE = date(2026, 3, 20)
MAX_WORKERS = 50
BATCH_SIZE  = 5000   # Phase 2: packages per batch before saving checkpoint
BATCH_TIMEOUT = 120  # seconds: per-batch as_completed timeout; hanging futures abandoned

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

# Build lookup by vuln_id
VULN_BY_ID = {c["vuln_id"]: c for c in PILOT_CANDIDATES}

# Vulnerable versions per upstream package: all published versions < fixed_version.
# Populated at startup from the npm registry cache.
VULNERABLE_VERSIONS = {}


# ---------------------------------------------------------------------------
# npm registry helpers
# ---------------------------------------------------------------------------

def _fetch_json(url, cache_source, cache_key):
    """Fetch URL (with caching). Returns parsed JSON or None on failure."""
    data = cache.get(cache_source, cache_key)
    if data is not None:
        return data
    try:
        r = requests.get(url, timeout=5)
        if r.status_code == 200:
            data = r.json()
            cache.set(cache_source, cache_key, data)
            return data
        # 404 means package/version not found — cache a sentinel so we don't retry
        if r.status_code == 404:
            cache.set(cache_source, cache_key, {"_not_found": True})
            return None
    except Exception:
        pass
    return None


def fetch_specific_version(package, version):
    """Fetch metadata for a single package version from the npm registry."""
    cache_key = f"{package}__{version}"
    url = NPM_VERSION_URL.format(package=package, version=version)
    data = _fetch_json(url, "npm_registry_version", cache_key)
    if data and data.get("_not_found"):
        return None
    return data


def fetch_packument(package):
    """Fetch the full packument (all versions + dates) for a package."""
    data = _fetch_json(NPM_PACKUMENT_URL.format(package=package),
                       "npm_registry", package)
    if data and data.get("_not_found"):
        return None
    return data


def fetch_packument_with_timeout(package, timeout_secs=15):
    """
    Fetch packument with a per-file timeout.
    If the file read hangs (e.g. OS-level lock from Defender), the daemon thread
    is abandoned after timeout_secs and None is returned. The package will be
    caught as a timed-out failure and written as a censored row.
    """
    result = [None]
    def _fetch():
        result[0] = fetch_packument(package)
    t = threading.Thread(target=_fetch, daemon=True)
    t.start()
    t.join(timeout_secs)
    return result[0]  # None if thread still alive (timed out)


def concurrent_fetch(tasks, fetch_fn, label, batch_timeout=None):
    """
    Fetch a list of (key, *args) tasks concurrently.
    tasks: list of (key, arg1, arg2, ...) tuples
    fetch_fn: function(arg1, arg2, ...) -> data
    batch_timeout: seconds before abandoning remaining futures (None = wait forever)
    Returns: {key: data or None}
    """
    results = {}
    total = len(tasks)
    done_count = 0

    # Use manual executor management so we can call shutdown(wait=False) on timeout
    # without being blocked by the context manager's implicit shutdown(wait=True).
    executor = ThreadPoolExecutor(max_workers=MAX_WORKERS)
    try:
        future_to_key = {
            executor.submit(fetch_fn, *task[1:]): task[0]
            for task in tasks
        }
        try:
            for future in as_completed(future_to_key, timeout=batch_timeout):
                key = future_to_key[future]
                try:
                    results[key] = future.result()
                except Exception:
                    results[key] = None
                done_count += 1
                if done_count % 2000 == 0:
                    print(f"    {label}: {done_count}/{total} done")
        except FuturesTimeoutError:
            abandoned = total - done_count
            print(f"    WARNING: {label} timed out after {batch_timeout}s "
                  f"— {abandoned} package(s) abandoned, marked as failed")
            for future, key in future_to_key.items():
                if key not in results:
                    results[key] = None
    finally:
        # cancel_futures=True cancels queued-but-not-started futures immediately;
        # already-running threads finish on their own (within their 5s request timeout).
        executor.shutdown(wait=False, cancel_futures=True)

    return results


# ---------------------------------------------------------------------------
# Vulnerable version list for each upstream package
# ---------------------------------------------------------------------------

def build_vulnerable_versions(upstream_package, fixed_version):
    """
    Return all published versions of the upstream package that are strictly
    less than fixed_version (in semver order). These are the vulnerable versions
    we check against when testing if a downstream constraint is exposed.
    """
    packument = fetch_packument(upstream_package)
    if not packument:
        return [semver_utils.last_version_before([], fixed_version)]  # fallback

    all_versions = list(packument.get("versions", {}).keys())
    fixed_parsed = semver_utils.parse_version(fixed_version)
    return [v for v in all_versions if semver_utils.parse_version(v) < fixed_parsed]


# ---------------------------------------------------------------------------
# Exposure check
# ---------------------------------------------------------------------------

def is_exposed(constraint, vulnerable_versions):
    """
    True if the constraint allows at least one vulnerable upstream version.
    Uses satisfies_constraint() from semver_utils.
    """
    if not constraint:
        return False
    return any(semver_utils.satisfies_constraint(v, constraint)
               for v in vulnerable_versions)


def is_semver_compatible(constraint, fixed_version):
    """
    True if the fixed version satisfies the downstream's declared constraint.
    (Predictor: semver_compatible — can the package adopt the fix without
    changing their package.json?)
    """
    return semver_utils.satisfies_constraint(fixed_version, constraint)


# ---------------------------------------------------------------------------
# Safe release detection
# ---------------------------------------------------------------------------

def parse_npm_date(date_str):
    """Parse an npm registry date string to a date object."""
    if not date_str:
        return None
    try:
        dt = datetime.fromisoformat(date_str.replace("Z", "+00:00"))
        return dt.date()
    except Exception:
        try:
            return datetime.strptime(date_str[:10], "%Y-%m-%d").date()
        except Exception:
            return None


def find_first_safe_release(packument, upstream_package, disclosure_date,
                             vulnerable_versions):
    """
    Scan all post-disclosure versions of the packument in chronological order.
    Return (version, date, mechanism) for the first safe release, or
    (None, None, None) if right-censored.

    Safe release mechanisms:
      'constraint_updated'  — constraint no longer intersects vulnerable range
      'dependency_removed'  — upstream package absent from dependencies entirely
    """
    time_map = packument.get("time", {})
    versions_meta = packument.get("versions", {})

    # Build list of all (version, published_date) — excluding special keys
    all_versions = []
    for v, ts in time_map.items():
        if v in ("created", "modified"):
            continue
        d = parse_npm_date(ts)
        if d and d >= disclosure_date:
            all_versions.append((v, d))

    all_versions.sort(key=lambda x: x[1])  # chronological

    for version, pub_date in all_versions:
        if pub_date > DATA_COLLECTION_DATE:
            break  # outside study window

        meta = versions_meta.get(version)
        if meta is None:
            continue  # retracted or malformed — skip

        deps = meta.get("dependencies", {})

        if upstream_package not in deps:
            return version, pub_date, "dependency_removed"

        constraint = deps[upstream_package]
        if not is_exposed(constraint, vulnerable_versions):
            return version, pub_date, "constraint_updated"

    return None, None, None


# ---------------------------------------------------------------------------
# Phase 2 helpers
# ---------------------------------------------------------------------------

def process_batch(batch_pkgs, packuments, pairs_by_pkg):
    """
    Given a batch of package names, their packuments, and the exposure pairs
    index, return a list of output rows (one per exposure pair in the batch).
    """
    rows = []
    for pkg in batch_pkgs:
        packument = packuments.get(pkg)
        for pair in pairs_by_pkg.get(pkg, []):
            vuln          = VULN_BY_ID[pair["vuln_id"]]
            disclosure    = date.fromisoformat(pair["disclosure_date"])
            vuln_versions = VULNERABLE_VERSIONS[vuln["package"]]

            if packument:
                safe_version, safe_date, mechanism = find_first_safe_release(
                    packument, vuln["package"], disclosure, vuln_versions
                )
            else:
                safe_version, safe_date, mechanism = None, None, None

            if safe_version:
                event         = 1
                survival_days = (safe_date - disclosure).days
            else:
                event         = 0
                survival_days = (DATA_COLLECTION_DATE - disclosure).days

            rows.append({
                **pair,
                "first_safe_version":     safe_version or "",
                "first_safe_date":        safe_date.isoformat() if safe_date else "",
                "safe_release_mechanism": mechanism or "",
                "event":                  event,
                "survival_time_days":     survival_days,
            })
    return rows


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    base_dir = os.path.join(os.path.dirname(__file__), "..")
    processed_dir = os.path.join(base_dir, "data", "processed")
    os.makedirs(processed_dir, exist_ok=True)

    # Load BigQuery results
    bq_path = os.path.join(base_dir, "data", "raw", "downstream_packages.csv")
    df = pd.read_csv(bq_path, parse_dates=False)
    print(f"Loaded {len(df):,} rows from downstream_packages.csv")
    print(f"  {df['downstream_package'].nunique():,} unique downstream packages")
    print(f"  {df['vuln_id'].nunique()} vulnerabilities\n")

    pre_df = df[df["version_role"] == "pre_disclosure_latest"].copy()

    # ------------------------------------------------------------------
    # Build vulnerable version lists for each upstream package
    # ------------------------------------------------------------------
    print("Building vulnerable version lists from npm registry...")
    upstream_packages = {c["package"]: c["fixed_version"] for c in PILOT_CANDIDATES}
    for pkg, fixed in upstream_packages.items():
        VULNERABLE_VERSIONS[pkg] = build_vulnerable_versions(pkg, fixed)
        print(f"  {pkg}: {len(VULNERABLE_VERSIONS[pkg])} vulnerable versions "
              f"(< {fixed})")
    print()

    phase1_path = os.path.join(processed_dir, "phase1_checkpoint.csv")

    # ------------------------------------------------------------------
    # Phase 1: Exposure check
    # Skip if checkpoint exists — load results directly from disk.
    # ------------------------------------------------------------------
    if os.path.exists(phase1_path):
        print("=== Phase 1: Skipped (checkpoint found) ===")
        exposure_pairs = pd.read_csv(phase1_path).to_dict("records")
        print(f"  {len(exposure_pairs):,} pairs loaded from phase1_checkpoint.csv\n")
    else:
        print("=== Phase 1: Exposure check ===")
        unique_pairs = pre_df[["downstream_package", "downstream_version"]].drop_duplicates()
        print(f"  {len(unique_pairs):,} unique (package, version) pairs to check")

        tasks = [(f"{row.downstream_package}__{row.downstream_version}",
                  row.downstream_package,
                  row.downstream_version)
                 for row in unique_pairs.itertuples()]

        version_data = concurrent_fetch(tasks, fetch_specific_version,
                                        "Phase 1 version fetch")
        print(f"  Fetch complete.\n")

        exposure_pairs = []

        for _, row in pre_df.iterrows():
            vuln    = VULN_BY_ID[row["vuln_id"]]
            pkg     = row["downstream_package"]
            version = row["downstream_version"]
            key     = f"{pkg}__{version}"

            vdata = version_data.get(key)
            if not vdata:
                continue

            deps       = vdata.get("dependencies", {})
            constraint = deps.get(vuln["package"])

            if constraint is None:
                continue

            vuln_versions = VULNERABLE_VERSIONS[vuln["package"]]
            if not is_exposed(constraint, vuln_versions):
                continue

            exposure_pairs.append({
                "vuln_id":                row["vuln_id"],
                "upstream_package":       vuln["package"],
                "disclosure_date":        row["disclosure_date"],
                "last_vuln_version":      vuln["last_vuln_version"],
                "fixed_version":          vuln["fixed_version"],
                "downstream_package":     pkg,
                "pre_disclosure_version": version,
                "pre_disclosure_date":    row["published_at"],
                "declared_constraint":    constraint,
                "semver_compatible":      1 if is_semver_compatible(
                                              constraint, vuln["fixed_version"]) else 0,
            })

        print(f"Phase 1 complete.")
        print(f"  {len(exposure_pairs):,} exposed (package, vuln) pairs found")

        from collections import Counter
        vuln_counts = Counter(p["vuln_id"] for p in exposure_pairs)
        for vid, count in sorted(vuln_counts.items()):
            pkg = VULN_BY_ID[vid]["package"]
            print(f"    {vid} ({pkg}): {count:,} exposed packages")
        print()

        pd.DataFrame(exposure_pairs).to_csv(phase1_path, index=False)
        print(f"Phase 1 checkpoint saved to data/processed/phase1_checkpoint.csv\n")

    # ------------------------------------------------------------------
    # Phase 2: Safe release detection — batched, one file per batch
    # ------------------------------------------------------------------
    print("=== Phase 2: Safe release detection ===")

    phase2_batches_dir      = os.path.join(processed_dir, "phase2_batches")
    phase2_blacklist_path   = os.path.join(processed_dir, "phase2_blacklist.txt")
    phase2_oversized_path   = os.path.join(processed_dir, "phase2_oversized.csv")
    npm_cache_dir           = os.path.join(base_dir, "data", "cache", "npm_registry")
    os.makedirs(phase2_batches_dir, exist_ok=True)

    # Load existing blacklist (packages that previously hung)
    if os.path.exists(phase2_blacklist_path):
        with open(phase2_blacklist_path) as f:
            blacklist = set(line.strip() for line in f if line.strip())
        print(f"  Blacklist loaded: {len(blacklist):,} packages")
    else:
        blacklist = set()

    # Resume: load done_packages from all existing batch files
    existing_files = sorted(glob.glob(os.path.join(phase2_batches_dir, "batch_*.csv")))
    if existing_files:
        done_df       = pd.concat([pd.read_csv(f) for f in existing_files], ignore_index=True)
        done_packages = set(done_df["downstream_package"].unique())
        print(f"  Found {len(existing_files)} batch file(s): "
              f"{len(done_packages):,} packages already processed")
    else:
        done_packages = set()

    # Build index: downstream_package -> list of exposure pairs
    pairs_by_pkg = {}
    for pair in exposure_pairs:
        pairs_by_pkg.setdefault(pair["downstream_package"], []).append(pair)

    all_exposed = list({p["downstream_package"] for p in exposure_pairs})

    # ------------------------------------------------------------------
    # Pre-blacklist: scan cache directory and blacklist any exposed package
    # with no cache file. No network attempts — all batches are cache hits.
    # ------------------------------------------------------------------
    MAX_PACKUMENT_BYTES = 5 * 1024 * 1024  # 5 MB — larger files hang json.load under Defender

    # Load already-recorded oversized packages so we don't re-append on resume
    already_oversized = set()
    if os.path.exists(phase2_oversized_path):
        import csv as _csv
        with open(phase2_oversized_path, newline="", encoding="utf-8") as f:
            for row in _csv.DictReader(f):
                already_oversized.add(row["downstream_package"])

    pre_blacklist_new  = set()
    oversized_rows     = []   # new oversized entries found this run
    for pkg in all_exposed:
        if pkg in done_packages or pkg in blacklist:
            continue
        safe_key   = pkg.replace("/", "__").replace("@", "AT")
        cache_file = os.path.join(npm_cache_dir, f"{safe_key}.json")
        if not os.path.exists(cache_file):
            pre_blacklist_new.add(pkg)
        elif os.path.getsize(cache_file) > MAX_PACKUMENT_BYTES:
            pre_blacklist_new.add(pkg)
            if pkg not in already_oversized:
                size_mb = os.path.getsize(cache_file) / (1024 * 1024)
                oversized_rows.append({"downstream_package": pkg, "packument_size_mb": f"{size_mb:.1f}"})

    # Append new oversized entries to the dedicated review file
    if oversized_rows:
        write_header = not os.path.exists(phase2_oversized_path)
        with open(phase2_oversized_path, "a", newline="", encoding="utf-8") as f:
            import csv as _csv2
            writer = _csv2.DictWriter(f, fieldnames=["downstream_package", "packument_size_mb"])
            if write_header:
                writer.writeheader()
            writer.writerows(oversized_rows)

    if pre_blacklist_new:
        blacklist.update(pre_blacklist_new)
        with open(phase2_blacklist_path, "a") as f:
            for pkg in sorted(pre_blacklist_new):
                f.write(pkg + "\n")
        n_uncached  = len(pre_blacklist_new) - len(oversized_rows)
        n_oversized = len(oversized_rows)
        threshold_mb = MAX_PACKUMENT_BYTES // (1024 * 1024)
        print(f"  Pre-blacklisted {len(pre_blacklist_new):,} packages (will be censored): "
              f"{n_uncached} uncached, {n_oversized} oversized (>{threshold_mb} MB) — "
              f"see phase2_oversized.csv for manual review")

    # Packages remaining: all exposed - already done - blacklisted
    remaining       = [p for p in all_exposed if p not in done_packages and p not in blacklist]
    total_remaining = len(remaining)
    next_batch_num  = len(existing_files) + 1  # continue numbering from last saved batch
    print(f"  {len(all_exposed):,} total exposed packages")
    print(f"  {len(done_packages):,} already processed")
    print(f"  {len(blacklist):,} blacklisted (will be censored)")
    print(f"  {total_remaining:,} remaining — all should be cache hits")
    print(f"  Starting at batch {next_batch_num}\n")

    total_batches = (total_remaining + BATCH_SIZE - 1) // BATCH_SIZE if total_remaining else 0

    for batch_idx, batch_start in enumerate(range(0, total_remaining, BATCH_SIZE)):
        batch_pkgs  = remaining[batch_start:batch_start + BATCH_SIZE]
        batch_num   = next_batch_num + batch_idx
        batch_file  = os.path.join(phase2_batches_dir, f"batch_{batch_num:03d}.csv")
        new_batches = batch_idx + 1
        print(f"  Batch {new_batches}/{total_batches} (file: batch_{batch_num:03d}.csv): "
              f"{len(batch_pkgs):,} packages...")

        # All remaining packages are guaranteed cache hits (pre-blacklist scan removes
        # any without a cache file). Read sequentially to avoid parallel disk I/O
        # triggering Windows Defender scanning overhead that freezes the process.
        packuments = {}
        timed_out  = set()
        last_pkg = None
        for i, pkg in enumerate(batch_pkgs):
            last_pkg = pkg
            data = fetch_packument_with_timeout(pkg, timeout_secs=15)
            packuments[pkg] = data
            if data is None:
                # Check if the file exists — if so it timed out; if not it's missing
                safe_key   = pkg.replace("/", "__").replace("@", "AT")
                cache_file = os.path.join(npm_cache_dir, f"{safe_key}.json")
                if os.path.exists(cache_file):
                    timed_out.add(pkg)
            if (i + 1) % 100 == 0:
                print(f"    loaded {i + 1}/{len(batch_pkgs)} packuments from cache... "
                      f"(last: {pkg})")

        # Packages that timed out: add to blacklist and oversized review file
        if timed_out:
            blacklist.update(timed_out)
            with open(phase2_blacklist_path, "a") as f:
                for pkg in sorted(timed_out):
                    f.write(pkg + "\n")
            # Record in oversized file for manual review (size unknown — mark as timeout)
            write_header = not os.path.exists(phase2_oversized_path)
            import csv as _csv_to
            with open(phase2_oversized_path, "a", newline="", encoding="utf-8") as f:
                writer = _csv_to.DictWriter(f, fieldnames=["downstream_package", "packument_size_mb"])
                if write_header:
                    writer.writeheader()
                for pkg in sorted(timed_out):
                    writer.writerow({"downstream_package": pkg, "packument_size_mb": "timeout"})
            print(f"    WARNING: {len(timed_out)} package(s) timed out — added to blacklist and phase2_oversized.csv")

        # Detect missing cache files (not pre-blacklisted, not a timeout) and add to blacklist
        surprise_failures = set()
        for pkg in batch_pkgs:
            if packuments.get(pkg) is None and pkg not in timed_out:
                safe_key   = pkg.replace("/", "__").replace("@", "AT")
                cache_file = os.path.join(npm_cache_dir, f"{safe_key}.json")
                if not os.path.exists(cache_file):
                    surprise_failures.add(pkg)
        if surprise_failures:
            blacklist.update(surprise_failures)
            with open(phase2_blacklist_path, "a") as f:
                for pkg in sorted(surprise_failures):
                    f.write(pkg + "\n")
            print(f"    WARNING: {len(surprise_failures)} surprise failure(s) added to blacklist")

        # Process exposure pairs and save as individual batch file
        batch_rows = process_batch(batch_pkgs, packuments, pairs_by_pkg)
        pd.DataFrame(batch_rows).to_csv(batch_file, index=False)

        done_count = batch_start + len(batch_pkgs)
        print(f"    {len(batch_rows):,} rows -> phase2_batches/batch_{batch_num:03d}.csv "
              f"({done_count + len(done_packages):,}/{len(all_exposed):,} packages done)\n")

    # ------------------------------------------------------------------
    # Censored rows for blacklisted packages — saved as batch_censored.csv
    # so they are included in the final concat but can be inspected separately.
    # ------------------------------------------------------------------
    censored_file = os.path.join(phase2_batches_dir, "batch_censored.csv")
    censored_rows = []
    for pkg in blacklist:
        if pkg in done_packages:
            continue
        for pair in pairs_by_pkg.get(pkg, []):
            vuln       = VULN_BY_ID[pair["vuln_id"]]
            disclosure = date.fromisoformat(pair["disclosure_date"])
            censored_rows.append({
                **pair,
                "first_safe_version":     "",
                "first_safe_date":        "",
                "safe_release_mechanism": "",
                "event":                  0,
                "survival_time_days":     (DATA_COLLECTION_DATE - disclosure).days,
            })
    if censored_rows:
        pd.DataFrame(censored_rows).to_csv(censored_file, index=False)
        print(f"  {len(censored_rows):,} censored rows → phase2_batches/batch_censored.csv\n")

    # ------------------------------------------------------------------
    # Compile final output: concatenate all batch files
    # ------------------------------------------------------------------
    print("=== Compiling final output ===")
    all_files = sorted(glob.glob(os.path.join(phase2_batches_dir, "batch_*.csv")))
    out_df    = pd.concat([pd.read_csv(f) for f in all_files], ignore_index=True)
    print(f"  {len(all_files)} batch file(s) concatenated — {len(out_df):,} total rows")

    print("\n=== Final summary ===")
    for vid in sorted(out_df["vuln_id"].unique()):
        sub   = out_df[out_df["vuln_id"] == vid]
        pkg   = sub["upstream_package"].iloc[0]
        n_evt = sub["event"].sum()
        n_cen = (sub["event"] == 0).sum()
        med   = sub[sub["event"] == 1]["survival_time_days"].median()
        print(f"  {vid} ({pkg}): {len(sub):,} cases — "
              f"{n_evt} events, {n_cen} censored, "
              f"median survival {int(med) if n_evt > 0 else 'n/a'} days")

    out_path = os.path.join(processed_dir, "exposure_cases.csv")
    out_df.to_csv(out_path, index=False)
    print(f"\nSaved {len(out_df):,} exposure cases to data/processed/exposure_cases.csv")


if __name__ == "__main__":
    main()
