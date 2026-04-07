"""
10_transitive_phase0_x_safe_dates.py

Phase 0 of the transitive exposure pipeline.

Builds a lookup table of X safe dates: for each (intermediate_package X, vuln_id),
the first date after disclosure when X published a version that no longer directly
exposes the vulnerable upstream (constraint updated or upstream removed).

This lookup is used in Phase 1 (exposure check for B) and Phase 2 (safe release
detection for B). B is safe once it publishes a version whose constraint on X
resolves only to X versions published on or after X's safe date.

Scope: depth-2 B packages only (where X directly depends on the vulnerable upstream).
For depth-3+ B packages, X is itself a transitive dependent — its safe date is
computed in the next depth round, not here.

Three sources, in priority order:
  1. exposure_cases.csv (event=1): X's first_safe_date already computed in script 04.
     Free — no packument fetch needed.
  2. exposure_cases.csv (event=0): X was exposed but never remediated. x_safe_date = null.
     Free — X routes B through a permanently vulnerable path.
  3. Not in exposure_cases: X was either not exposed or excluded from the direct study.
     Fetch X's packument and determine:
       a. Was X exposed at disclosure? (pre-disclosure version's constraint on upstream
          intersected the vulnerable range)
       b. If yes: find first post-disclosure safe release (same logic as script 04).
       c. If no: X was never exposed through this upstream — mark x_safe_date as
          PRE_DISCLOSURE (meaning B packages routing through this X are not transitively
          exposed via this upstream, regardless of B's constraint on X).

Output:
  data/processed/x_safe_dates.csv
  Columns: intermediate_package, vuln_id, upstream_package, x_safe_date, source
    x_safe_date: ISO date string, or '' (never remediated), or 'PRE_DISCLOSURE' (never exposed)
    source: 'exposure_cases_event1' | 'exposure_cases_event0' |
            'packument_exposed_remediated' | 'packument_exposed_never' |
            'packument_not_exposed' | 'packument_fetch_failed'
  data/output/10_transitive_phase0_<date>.txt   run summary
"""

import os
import sys
import threading
import requests
import pandas as pd
from datetime import date, datetime
from collections import defaultdict

sys.path.insert(0, os.path.dirname(__file__))
import cache
import semver_utils

# ── Constants ──────────────────────────────────────────────────────────────────
NPM_PACKUMENT_URL    = "https://registry.npmjs.org/{package}"
DATA_COLLECTION_DATE = date(2026, 3, 20)
TOP_X_COUNT          = 1661   # covers 99% of B packages
MAX_PACKUMENT_BYTES  = 5 * 1024 * 1024   # 5 MB — skip oversized (same as script 04)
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

VULN_BY_ID       = {c["vuln_id"]: c for c in PILOT_CANDIDATES}
UPSTREAM_BY_NAME = {c["package"] for c in PILOT_CANDIDATES}


# ── Paths ──────────────────────────────────────────────────────────────────────
base_dir      = os.path.join(os.path.dirname(__file__), "..")
processed_dir = os.path.join(base_dir, "data", "processed")
output_dir    = os.path.join(base_dir, "data", "output")
npm_cache_dir = os.path.join(base_dir, "data", "cache", "npm_registry")
os.makedirs(processed_dir, exist_ok=True)
os.makedirs(output_dir,    exist_ok=True)

date_str    = datetime.now().strftime("%Y-%m-%d")
output_path = os.path.join(output_dir,    f"10_transitive_phase0_{date_str}.txt")
out_csv     = os.path.join(processed_dir, "x_safe_dates.csv")

lines = []
def p(text=""):
    print(text)
    lines.append(str(text))


# ── npm registry helpers (same pattern as script 04) ──────────────────────────

def fetch_packument(package):
    data = cache.get("npm_registry", package)
    if data is not None:
        return data if not data.get("_not_found") else None
    try:
        r = requests.get(NPM_PACKUMENT_URL.format(package=package), timeout=10)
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


# ── Vulnerable version lists ───────────────────────────────────────────────────

def build_vulnerable_versions(upstream_package, fixed_version):
    packument = fetch_packument(upstream_package)
    if not packument:
        return []
    fixed_parsed = semver_utils.parse_version(fixed_version)
    return [v for v in packument.get("versions", {}).keys()
            if semver_utils.parse_version(v) < fixed_parsed]


# ── Core logic (mirrors script 04 find_first_safe_release) ────────────────────

def is_exposed(constraint, vulnerable_versions):
    if not constraint:
        return False
    return any(semver_utils.satisfies_constraint(v, constraint)
               for v in vulnerable_versions)


def find_x_safe_date(packument, upstream_package, disclosure_date, vulnerable_versions):
    """
    Scan X's post-disclosure versions chronologically.
    Return (version, date, mechanism) for first safe release, or (None, None, None).
    Same logic as script 04's find_first_safe_release.
    """
    time_map      = packument.get("time", {})
    versions_meta = packument.get("versions", {})

    post_versions = []
    for v, ts in time_map.items():
        if v in ("created", "modified"):
            continue
        d = parse_npm_date(ts)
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
        if upstream_package not in deps:
            return version, pub_date, "dependency_removed"
        if not is_exposed(deps[upstream_package], vulnerable_versions):
            return version, pub_date, "constraint_updated"

    return None, None, None


def find_x_pre_disclosure_exposure(packument, upstream_package,
                                    disclosure_date, vulnerable_versions):
    """
    Check whether X was exposed at disclosure time: does X's pre-disclosure
    latest version declare a constraint on upstream that intersects the vulnerable range?
    Returns (was_exposed: bool, constraint: str or None).
    """
    time_map      = packument.get("time", {})
    versions_meta = packument.get("versions", {})

    pre_versions = []
    for v, ts in time_map.items():
        if v in ("created", "modified"):
            continue
        d = parse_npm_date(ts)
        if d and d < disclosure_date:
            pre_versions.append((v, d))

    if not pre_versions:
        return False, None

    pre_versions.sort(key=lambda x: x[1], reverse=True)
    latest_pre_version = pre_versions[0][0]

    meta = versions_meta.get(latest_pre_version)
    if not meta:
        return False, None

    constraint = meta.get("dependencies", {}).get(upstream_package)
    if constraint is None:
        return False, None

    return is_exposed(constraint, vulnerable_versions), constraint


# ── Main ───────────────────────────────────────────────────────────────────────

def main():
    # ── Load transitive data ───────────────────────────────────────────────────
    p("Loading downstream_packages_transitive.csv ...")
    df  = pd.read_csv(os.path.join(base_dir, "data", "raw", "downstream_packages_transitive.csv"))
    pre = df[df["version_role"] == "pre_disclosure_latest"]

    # Scope to depth-2 B packages: X directly depends on the upstream
    pre_depth2 = pre[pre["minimum_depth"] == 2]
    p(f"Depth-2 pre-disclosure rows: {len(pre_depth2):,}")
    p()

    # Top 1,661 intermediates by B-package coverage (across all depths)
    x_coverage = pre.groupby("intermediate_package")["downstream_package"].nunique().sort_values(ascending=False)
    top_x      = set(x_coverage.head(TOP_X_COUNT).index)

    # Intermediates specifically needed for depth-2 B packages
    depth2_x = set(pre_depth2["intermediate_package"].unique())
    p(f"Unique X packages for depth-2 B packages: {len(depth2_x):,}")
    p(f"Of those in top-{TOP_X_COUNT} list:        {len(depth2_x & top_x):,}")
    p()

    # Build (X, vuln_id, upstream_package) triples for depth-2 cases
    depth2_pairs = (
        pre_depth2[["intermediate_package", "vuln_id", "upstream_package"]]
        .drop_duplicates()
    )
    p(f"Unique (X, vuln_id) pairs for depth-2: {len(depth2_pairs):,}")
    p()

    # ── Build vulnerable version lists ────────────────────────────────────────
    p("Building vulnerable version lists from npm registry cache ...")
    vuln_versions = {}
    for c in PILOT_CANDIDATES:
        vuln_versions[c["package"]] = build_vulnerable_versions(c["package"], c["fixed_version"])
        p(f"  {c['package']}: {len(vuln_versions[c['package']])} vulnerable versions (< {c['fixed_version']})")
    p()

    # ── Source 1 & 2: exposure_cases.csv ──────────────────────────────────────
    p("Loading exposure_cases.csv ...")
    ec = pd.read_csv(os.path.join(processed_dir, "exposure_cases.csv"))
    ec_event1 = ec[ec["event"] == 1][["downstream_package", "vuln_id", "first_safe_date"]].copy()
    ec_event0 = ec[ec["event"] == 0][["downstream_package", "vuln_id"]].copy()

    # Index as (package, vuln_id) -> first_safe_date
    ec1_index = {(r.downstream_package, r.vuln_id): r.first_safe_date
                 for r in ec_event1.itertuples()}
    ec0_set   = {(r.downstream_package, r.vuln_id) for r in ec_event0.itertuples()}
    p(f"  event=1 entries: {len(ec1_index):,}")
    p(f"  event=0 entries: {len(ec0_set):,}")
    p()

    # ── Build x_safe_dates for all depth-2 (X, vuln_id) pairs ────────────────
    rows       = []
    need_fetch = []   # (x_pkg, vuln_id, upstream_pkg, disclosure_date) for source 3

    for _, pair in depth2_pairs.iterrows():
        x_pkg    = pair["intermediate_package"]
        vid      = pair["vuln_id"]
        upstream = pair["upstream_package"]
        key      = (x_pkg, vid)

        if key in ec1_index:
            rows.append({
                "intermediate_package": x_pkg,
                "vuln_id":              vid,
                "upstream_package":     upstream,
                "x_safe_date":          ec1_index[key],
                "source":               "exposure_cases_event1",
            })
        elif key in ec0_set:
            rows.append({
                "intermediate_package": x_pkg,
                "vuln_id":              vid,
                "upstream_package":     upstream,
                "x_safe_date":          "",
                "source":               "exposure_cases_event0",
            })
        else:
            vuln = VULN_BY_ID[vid]
            need_fetch.append((x_pkg, vid, upstream, vuln["disclosure_date"]))

    p(f"Source breakdown before packument fetches:")
    p(f"  exposure_cases_event1 (safe date known):     {sum(1 for r in rows if r['source'] == 'exposure_cases_event1'):>6,}")
    p(f"  exposure_cases_event0 (never remediated):    {sum(1 for r in rows if r['source'] == 'exposure_cases_event0'):>6,}")
    p(f"  Needs packument fetch:                       {len(need_fetch):>6,}")
    p()

    # ── Source 3: packument fetches ───────────────────────────────────────────
    # Group by X package to avoid fetching the same packument multiple times
    # (same X may appear for multiple vuln_ids)
    fetch_by_pkg = defaultdict(list)
    for x_pkg, vid, upstream, disc_date in need_fetch:
        fetch_by_pkg[x_pkg].append((vid, upstream, disc_date))

    p(f"Unique X packages needing packument fetch: {len(fetch_by_pkg):,}")
    p("Fetching packuments (sequential to avoid Defender conflicts) ...")
    p()

    # ── Checkpoint: resume from previously completed packuments ──────────────
    CHECKPOINT_INTERVAL = 50   # save rows to disk every N packuments processed
    checkpoint_path     = os.path.join(processed_dir, "phase0_checkpoint.csv")

    completed_x = set()
    if os.path.exists(checkpoint_path):
        ckpt_df = pd.read_csv(checkpoint_path)
        rows.extend(ckpt_df.to_dict("records"))
        completed_x = set(ckpt_df["intermediate_package"].unique())
        p(f"Checkpoint found: {len(completed_x):,} X packages already processed — resuming.")
        p()

    pkg_list        = [x for x in fetch_by_pkg if x not in completed_x]
    fetch_results   = {}
    oversized_count = 0
    timeout_count   = 0
    start_time      = datetime.now()

    p(f"Packages remaining after checkpoint: {len(pkg_list):,}")
    p()

    for i, x_pkg in enumerate(pkg_list, 1):
        # Check cache file size before loading — skip oversized (same as script 04)
        safe_key   = x_pkg.replace("/", "__").replace("@", "AT")
        cache_file = os.path.join(npm_cache_dir, f"{safe_key}.json")

        if os.path.exists(cache_file) and os.path.getsize(cache_file) > MAX_PACKUMENT_BYTES:
            fetch_results[x_pkg] = None
            oversized_count += 1
        else:
            data = fetch_packument_with_timeout(x_pkg)
            if data is None and os.path.exists(cache_file):
                timeout_count += 1
            fetch_results[x_pkg] = data

        # Process this X's (vuln_id) pairs immediately so rows are available for checkpoint
        packument = fetch_results[x_pkg]
        for vid, upstream, disc_date_str in fetch_by_pkg[x_pkg]:
            disc_date = date.fromisoformat(disc_date_str)
            vuln_vers = vuln_versions[upstream]

            if packument is None:
                rows.append({
                    "intermediate_package": x_pkg,
                    "vuln_id":              vid,
                    "upstream_package":     upstream,
                    "x_safe_date":          "",
                    "source":               "packument_fetch_failed",
                })
                continue

            was_exposed, _ = find_x_pre_disclosure_exposure(
                packument, upstream, disc_date, vuln_vers)

            if not was_exposed:
                rows.append({
                    "intermediate_package": x_pkg,
                    "vuln_id":              vid,
                    "upstream_package":     upstream,
                    "x_safe_date":          "PRE_DISCLOSURE",
                    "source":               "packument_not_exposed",
                })
            else:
                safe_ver, safe_dt, _ = find_x_safe_date(
                    packument, upstream, disc_date, vuln_vers)
                rows.append({
                    "intermediate_package": x_pkg,
                    "vuln_id":              vid,
                    "upstream_package":     upstream,
                    "x_safe_date":          safe_dt.isoformat() if safe_dt else "",
                    "source":               "packument_exposed_remediated" if safe_dt else "packument_exposed_never",
                })

        if i % CHECKPOINT_INTERVAL == 0:
            elapsed = (datetime.now() - start_time).total_seconds()
            rate    = i / elapsed if elapsed > 0 else 0
            ts      = datetime.now().strftime("%H:%M:%S")
            pd.DataFrame(rows).to_csv(checkpoint_path, index=False)
            p(f"  [{ts}] {i}/{len(pkg_list)} packuments processed "
              f"({rate:.1f}/sec) — checkpoint saved ({len(rows):,} rows total)")

    p()
    p(f"Packument fetch summary:")
    p(f"  Loaded successfully: {sum(1 for v in fetch_results.values() if v is not None):,}")
    p(f"  Oversized (>{MAX_PACKUMENT_BYTES // 1024 // 1024} MB, skipped): {oversized_count}")
    p(f"  Timeouts:            {timeout_count}")
    p(f"  Failed/not found:    {sum(1 for v in fetch_results.values() if v is None) - oversized_count - timeout_count}")
    p()

    # ── Save output ───────────────────────────────────────────────────────────
    out_df = pd.DataFrame(rows)
    out_df.to_csv(out_csv, index=False)

    # Clean up checkpoint once final output is written
    if os.path.exists(checkpoint_path):
        os.remove(checkpoint_path)
        p("Checkpoint file removed (final output written).")

    p("=" * 60)
    p("RESULTS SUMMARY")
    p("=" * 60)
    source_counts = out_df["source"].value_counts()
    p(source_counts.to_string())
    p()

    x_with_safe_date    = out_df[out_df["x_safe_date"].str.len() == 10]  # ISO date
    x_pre_disclosure    = out_df[out_df["x_safe_date"] == "PRE_DISCLOSURE"]
    x_never_remediated  = out_df[out_df["x_safe_date"] == ""]

    p(f"X packages with known safe date:   {len(x_with_safe_date):,}")
    p(f"X packages never exposed (pre-disclosure): {len(x_pre_disclosure):,}")
    p(f"X packages never remediated / failed:      {len(x_never_remediated):,}")
    p()
    p(f"Output saved: {out_csv}")
    p(f"Total rows:   {len(out_df):,}")

    with open(output_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))
    print(f"\nRun summary saved: {output_path}")


if __name__ == "__main__":
    main()
