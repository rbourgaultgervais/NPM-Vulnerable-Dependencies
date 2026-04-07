"""
11_transitive_phase1_exposure.py

Phase 1 of the transitive exposure pipeline — exposure check for B packages.

For each depth-2 (B, vuln_id) pre-disclosure pair:
  1. Skip if X's x_safe_date is PRE_DISCLOSURE — X was never vulnerable, B not exposed.
  2. Fetch B's specific pre-disclosure version metadata from the npm registry.
  3. Extract B's declared constraint on X from B's dependencies field.
  4. If X is absent from B's dependencies: skip — BigQuery resolved the path but
     B's package.json doesn't declare X directly (rare edge case).
  5. Otherwise: B is exposed. Record the constraint on X.

Exposure logic:
  If x_safe_date != PRE_DISCLOSURE, X was vulnerable at disclosure time. B's
  pre-disclosure version predates disclosure, so X had not yet remediated when
  B was published. B was exposed as long as it declared X as a dependency.
  We do NOT need to check if B's constraint satisfies a specific X version —
  any version of X available at B's publication time was vulnerable.

semver_compatible (transitive definition):
  Does B's constraint on X allow any X version published on or after X's safe date?
  Computed here if X's safe date is known; otherwise set to 0 (cannot auto-update).
  Requires loading X's packument from cache to get X's version dates.

Concurrency: ThreadPoolExecutor for specific-version fetches (same as script 04).
Checkpointing: batch saves every BATCH_SIZE packages processed.

Input:
  data/raw/downstream_packages_transitive.csv
  data/processed/x_safe_dates.csv

Output:
  data/processed/transitive_phase1_checkpoint.csv   incremental checkpoint
  data/processed/transitive_exposure_pairs.csv      final exposed pairs
  data/output/11_transitive_phase1_<date>.txt        run summary
"""

import os
import sys
import csv
from datetime import date, datetime
from concurrent.futures import ThreadPoolExecutor, as_completed, TimeoutError as FuturesTimeoutError
from collections import defaultdict

import requests
import pandas as pd

sys.path.insert(0, os.path.dirname(__file__))
import cache
import semver_utils

# ── Constants ──────────────────────────────────────────────────────────────────
NPM_VERSION_URL   = "https://registry.npmjs.org/{package}/{version}"
DATA_COLLECTION_DATE = date(2026, 3, 20)
MAX_WORKERS  = 50
BATCH_SIZE   = 2000
PROGRESS_INTERVAL = 500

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
VULN_BY_ID = {c["vuln_id"]: c for c in PILOT_CANDIDATES}

# ── Paths ──────────────────────────────────────────────────────────────────────
base_dir      = os.path.join(os.path.dirname(__file__), "..")
processed_dir = os.path.join(base_dir, "data", "processed")
output_dir    = os.path.join(base_dir, "data", "output")
npm_cache_dir = os.path.join(base_dir, "data", "cache", "npm_registry")
os.makedirs(processed_dir, exist_ok=True)
os.makedirs(output_dir, exist_ok=True)

date_str      = datetime.now().strftime("%Y-%m-%d")
output_path   = os.path.join(output_dir,    f"11_transitive_phase1_{date_str}.txt")
checkpoint_path = os.path.join(processed_dir, "transitive_phase1_checkpoint.csv")
out_csv       = os.path.join(processed_dir, "transitive_exposure_pairs.csv")

OUTPUT_COLS = [
    "vuln_id", "upstream_package", "disclosure_date", "last_vuln_version", "fixed_version",
    "downstream_package", "pre_disclosure_version", "pre_disclosure_date",
    "intermediate_package", "minimum_depth",
    "constraint_on_x", "semver_compatible_transitive",
    "x_safe_date",
]

lines = []
def p(text=""):
    print(text)
    lines.append(str(text))


# ── npm registry helpers ───────────────────────────────────────────────────────

def fetch_specific_version(package, version):
    cache_key = f"{package}__{version}"
    data = cache.get("npm_registry_version", cache_key)
    if data is not None:
        return data if not data.get("_not_found") else None
    try:
        r = requests.get(NPM_VERSION_URL.format(package=package, version=version), timeout=5)
        if r.status_code == 200:
            data = r.json()
            cache.set("npm_registry_version", cache_key, data)
            return data
        if r.status_code == 404:
            cache.set("npm_registry_version", cache_key, {"_not_found": True})
    except Exception:
        pass
    return None


def concurrent_fetch(tasks, fetch_fn, label, batch_timeout=120):
    """Fetch list of (key, pkg, version) tasks concurrently. Returns {key: data}."""
    results    = {}
    total      = len(tasks)
    done_count = 0
    start      = datetime.now()

    executor = ThreadPoolExecutor(max_workers=MAX_WORKERS)
    try:
        future_to_key = {executor.submit(fetch_fn, *t[1:]): t[0] for t in tasks}
        try:
            for future in as_completed(future_to_key, timeout=batch_timeout):
                key = future_to_key[future]
                try:
                    results[key] = future.result()
                except Exception:
                    results[key] = None
                done_count += 1
                if done_count % PROGRESS_INTERVAL == 0:
                    elapsed = (datetime.now() - start).total_seconds()
                    rate    = done_count / elapsed if elapsed > 0 else 0
                    ts      = datetime.now().strftime("%H:%M:%S")
                    print(f"  [{ts}] {done_count:,}/{total:,} fetched ({rate:.0f}/sec)")
        except FuturesTimeoutError:
            abandoned = total - done_count
            print(f"  WARNING: batch timed out — {abandoned} tasks abandoned")
            for future, key in future_to_key.items():
                if key not in results:
                    results[key] = None
    finally:
        executor.shutdown(wait=False, cancel_futures=True)
    return results


# ── semver_compatible for transitive case ─────────────────────────────────────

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


def load_x_versions_from_cache(x_pkg):
    """Load X's packument from npm_registry cache. Returns {version: published_date} or {}."""
    data = cache.get("npm_registry", x_pkg)
    if not data or data.get("_not_found"):
        return {}
    time_map = data.get("time", {})
    result   = {}
    for v, ts in time_map.items():
        if v in ("created", "modified"):
            continue
        d = parse_npm_date(ts)
        if d:
            result[v] = d
    return result


def compute_semver_compatible_transitive(constraint_on_x, x_safe_date_str, x_pkg):
    """
    1 if B's constraint on X allows at least one X version published on or after
    X's safe date (i.e. a safe upgrade path exists without changing package.json).
    0 otherwise — B must manually update its constraint or remove X.
    Returns 0 if x_safe_date is unknown/null (no safe X version exists).
    """
    if not x_safe_date_str or x_safe_date_str in ("", "PRE_DISCLOSURE"):
        return 0
    try:
        x_safe = date.fromisoformat(x_safe_date_str)
    except Exception:
        return 0

    x_versions = load_x_versions_from_cache(x_pkg)
    if not x_versions:
        return 0

    for v, pub_date in x_versions.items():
        if pub_date >= x_safe and semver_utils.satisfies_constraint(v, constraint_on_x):
            return 1
    return 0


# ── Main ───────────────────────────────────────────────────────────────────────

def main():
    # ── Load inputs ───────────────────────────────────────────────────────────
    p(f"[{datetime.now().strftime('%H:%M:%S')}] Loading inputs ...")
    df  = pd.read_csv(os.path.join(base_dir, "data", "raw", "downstream_packages_transitive.csv"))
    pre = df[(df["version_role"] == "pre_disclosure_latest") & (df["minimum_depth"] == 2)].copy()
    p(f"  Depth-2 pre-disclosure rows: {len(pre):,}")

    x_safe = pd.read_csv(os.path.join(processed_dir, "x_safe_dates.csv"))
    # Build lookup: (intermediate_package, vuln_id) -> x_safe_date
    x_safe_index = {
        (r.intermediate_package, r.vuln_id): r.x_safe_date
        for r in x_safe.itertuples()
    }
    p(f"  x_safe_dates entries: {len(x_safe_index):,}")
    p()

    # ── Filter: skip PRE_DISCLOSURE and pairs with no x_safe entry ────────────
    def get_x_safe(row):
        return x_safe_index.get((row["intermediate_package"], row["vuln_id"]), None)

    pre["x_safe_date"] = pre.apply(get_x_safe, axis=1)

    pre_disclosure_count = (pre["x_safe_date"] == "PRE_DISCLOSURE").sum()
    no_entry_count       = pre["x_safe_date"].isna().sum()
    candidates           = pre[
        (pre["x_safe_date"] != "PRE_DISCLOSURE") & pre["x_safe_date"].notna()
    ].copy()

    p(f"Pre-disclosure filter:")
    p(f"  PRE_DISCLOSURE (X never vulnerable): {pre_disclosure_count:,} — skipped")
    p(f"  No x_safe entry (X not in top-1661): {no_entry_count:,} — skipped (right-censored in Phase 2)")
    p(f"  Candidates for exposure check:        {len(candidates):,}")
    p()

    # ── Resume from checkpoint ────────────────────────────────────────────────
    done_keys = set()
    if os.path.exists(checkpoint_path):
        ckpt = pd.read_csv(checkpoint_path)
        done_keys = set(zip(ckpt["downstream_package"], ckpt["vuln_id"]))
        p(f"Checkpoint found: {len(done_keys):,} pairs already processed — resuming.")
        p()

    remaining = candidates[
        ~candidates.apply(lambda r: (r["downstream_package"], r["vuln_id"]) in done_keys, axis=1)
    ]
    p(f"Pairs remaining: {len(remaining):,}")
    p()

    # ── Fetch specific versions in batches ────────────────────────────────────
    # One fetch per unique (downstream_package, downstream_version) pair
    unique_pkg_versions = remaining[["downstream_package", "downstream_version"]].drop_duplicates()
    p(f"Unique (package, version) pairs to fetch: {len(unique_pkg_versions):,}")
    p()

    all_exposure_pairs = list(pd.read_csv(checkpoint_path).to_dict("records")) if os.path.exists(checkpoint_path) else []

    batch_num  = 0
    total_pkgs = len(unique_pkg_versions)

    for batch_start in range(0, total_pkgs, BATCH_SIZE):
        batch_num += 1
        batch_pv   = unique_pkg_versions.iloc[batch_start:batch_start + BATCH_SIZE]
        ts         = datetime.now().strftime("%H:%M:%S")
        p(f"[{ts}] Batch {batch_num}: fetching {len(batch_pv):,} versions "
          f"(packages {batch_start + 1:,}–{min(batch_start + BATCH_SIZE, total_pkgs):,} of {total_pkgs:,}) ...")

        tasks = [
            (f"{r.downstream_package}__{r.downstream_version}",
             r.downstream_package,
             r.downstream_version)
            for r in batch_pv.itertuples()
        ]
        version_data = concurrent_fetch(tasks, fetch_specific_version, f"batch {batch_num}", batch_timeout=None)

        # Filter remaining rows to this batch's packages
        batch_pkg_set = set(batch_pv["downstream_package"])
        batch_rows    = remaining[remaining["downstream_package"].isin(batch_pkg_set)]

        n_exposed = 0
        for _, row in batch_rows.iterrows():
            key   = f"{row['downstream_package']}__{row['downstream_version']}"
            vdata = version_data.get(key)
            if not vdata:
                continue

            deps          = vdata.get("dependencies", {})
            x_pkg         = row["intermediate_package"]
            constraint_on_x = deps.get(x_pkg)

            if constraint_on_x is None:
                # X not in B's declared dependencies — BigQuery edge case, skip
                continue

            x_safe_date_str = row["x_safe_date"]
            sc = compute_semver_compatible_transitive(constraint_on_x, x_safe_date_str, x_pkg)

            all_exposure_pairs.append({
                "vuln_id":                       row["vuln_id"],
                "upstream_package":              row["upstream_package"],
                "disclosure_date":               row["disclosure_date"],
                "last_vuln_version":             row["last_vuln_version"],
                "fixed_version":                 row["fixed_version"],
                "downstream_package":            row["downstream_package"],
                "pre_disclosure_version":        row["downstream_version"],
                "pre_disclosure_date":           row["published_at"],
                "intermediate_package":          x_pkg,
                "minimum_depth":                 row["minimum_depth"],
                "constraint_on_x":               constraint_on_x,
                "semver_compatible_transitive":  sc,
                "x_safe_date":                   x_safe_date_str,
            })
            n_exposed += 1

        # Save checkpoint after each batch
        pd.DataFrame(all_exposure_pairs).to_csv(checkpoint_path, index=False)
        ts = datetime.now().strftime("%H:%M:%S")
        p(f"  [{ts}] Batch {batch_num} done: {n_exposed:,} exposed pairs found — "
          f"checkpoint saved ({len(all_exposure_pairs):,} total so far)")
        p()

    # ── Write final output ────────────────────────────────────────────────────
    out_df = pd.DataFrame(all_exposure_pairs)
    out_df.to_csv(out_csv, index=False)

    if os.path.exists(checkpoint_path):
        os.remove(checkpoint_path)

    p("=" * 60)
    p("PHASE 1 COMPLETE")
    p("=" * 60)
    p(f"Total exposed (B, vuln_id) pairs: {len(out_df):,}")
    p()
    p("By vulnerability:")
    for vid in sorted(out_df["vuln_id"].unique()):
        sub = out_df[out_df["vuln_id"] == vid]
        upstream = sub["upstream_package"].iloc[0]
        sc_rate  = sub["semver_compatible_transitive"].mean() * 100
        p(f"  {vid} ({upstream}): {len(sub):,} exposed  ({sc_rate:.1f}% semver-compatible)")
    p()
    p(f"semver_compatible_transitive = 1: {out_df['semver_compatible_transitive'].sum():,} "
      f"({out_df['semver_compatible_transitive'].mean()*100:.1f}%)")
    p(f"Output saved: {out_csv}")

    with open(output_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))
    print(f"\nRun summary saved: {output_path}")


if __name__ == "__main__":
    main()
