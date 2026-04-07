"""
03d_get_downstream_packages_transitive.py

For each pilot candidate vulnerability, retrieves all downstream npm packages that
TRANSITIVELY depended on the upstream vulnerable package at the time of disclosure,
at MinimumDepth 2-10.

Key differences from 03_get_downstream_packages.py:
  - MinimumDepth 2-10 only (direct deps already collected in script 03)
  - Returns minimum_depth, intermediate_package, resolved_upstream_version
  - Single combined query for all upstream packages (one table scan, not eight)
  - Staging file + sentinel for crash recovery: BigQuery is not re-queried on re-run
    if the staging file is already complete

Intermediate package selection:
  When multiple direct dependencies of B lead to the upstream, the one corresponding
  to the shallowest path is used. Ties broken alphabetically for determinism.

  For any depth-N transitive package B depending on upstream U:
    - intermediate_package X is B's direct dependency such that X has a path to U
      of length N-1. Script 04 checks B's declared constraint on X to determine
      exposure and safe release — never on U directly.

Protections:
  - Dry run: reports estimated bytes and cost before charging anything
  - Requires explicit confirmation to proceed
  - maximum_bytes_billed hard cap (5 TB = ~$25 maximum)
  - Staging CSV written row-by-row as results stream — no full result held in memory
  - Sentinel file marks staging as complete; on re-run, BigQuery is skipped entirely
  - Progress printed every 100,000 rows streamed

Output:
  data/processed/03d_staging.csv                       raw BigQuery results
  data/processed/03d_staging.csv.complete              sentinel (staging is complete)
  data/raw/downstream_packages_transitive.csv          final output

Columns (same as downstream_packages.csv, plus three new):
  vuln_id, upstream_package, disclosure_date, last_vuln_version, fixed_version,
  downstream_package, downstream_version, published_at, version_role,
  minimum_depth, intermediate_package, resolved_upstream_version

Usage:
  python scripts/03d_get_downstream_packages_transitive.py
"""

import csv
import os
import sys
from datetime import datetime

from google.cloud import bigquery

PROJECT_ID = "npm-vuln-study"
DATASET    = "bigquery-public-data.deps_dev_v1"
DEP_TABLE  = f"`{DATASET}.Dependencies`"
PV_TABLE   = f"`{DATASET}.PackageVersions`"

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

MAX_BYTES_BILLED  = 5 * 1024 ** 4   # 5 TB (~$25 hard cap)
MAX_DEPTH         = 10
PROGRESS_INTERVAL = 100_000

BASE_DIR      = os.path.join(os.path.dirname(__file__), "..")
STAGING_PATH  = os.path.join(BASE_DIR, "data", "processed", "03d_staging.csv")
SENTINEL_PATH = STAGING_PATH + ".complete"
OUTPUT_PATH   = os.path.join(BASE_DIR, "data", "raw", "downstream_packages_transitive.csv")

OUTPUT_COLS = [
    "vuln_id", "upstream_package", "disclosure_date", "last_vuln_version", "fixed_version",
    "downstream_package", "downstream_version", "published_at", "version_role",
    "minimum_depth", "intermediate_package", "resolved_upstream_version",
]


def get_client():
    return bigquery.Client(project=PROJECT_ID)


def get_latest_snapshots(client):
    """Fetch the most recent SnapshotAt from each table independently."""
    print("Fetching latest snapshot dates...")
    dep_snap = list(client.query(
        f"SELECT MAX(SnapshotAt) AS latest FROM {DEP_TABLE} WHERE System = 'NPM'"
    ).result())[0].latest
    pv_snap = list(client.query(
        f"SELECT MAX(SnapshotAt) AS latest FROM {PV_TABLE} WHERE System = 'NPM'"
    ).result())[0].latest
    print(f"  Dependencies snapshot:    {dep_snap}")
    print(f"  PackageVersions snapshot: {pv_snap}")
    return dep_snap, pv_snap


def build_query():
    """
    Single combined query for all upstream packages.

    Three passes of the Dependencies table (one SnapshotAt-filtered scan each):
      1. transitive_deps  — (B, U) pairs at MinimumDepth 2-10
      2. direct_deps      — (B, X) pairs at MinimumDepth 1 (B's declared dependencies)
      3. x_to_upstream    — (X, U) pairs at any depth (to confirm X leads to U)

    The join condition `x_to_upstream.depth = B_to_U.depth - 1` ensures X is the
    direct dependency of B that connects to U along the shallowest path.
    ROW_NUMBER() with ORDER BY intermediate_package breaks ties alphabetically.
    """
    # Build disclosure_info CTE from PILOT_CANDIDATES (hardcoded — no parameters)
    disclosure_rows = []
    for c in PILOT_CANDIDATES:
        disclosure_rows.append(
            f"    SELECT '{c['vuln_id']}' AS vuln_id, '{c['package']}' AS upstream, "
            f"TIMESTAMP '{c['disclosure_date']} 00:00:00 UTC' AS disclosure_ts, "
            f"'{c['last_vuln_version']}' AS last_vuln_version, "
            f"'{c['fixed_version']}' AS fixed_version"
        )
    disclosure_union = "\n    UNION ALL\n".join(disclosure_rows)

    upstream_set  = sorted({c["package"] for c in PILOT_CANDIDATES})
    upstream_list = ", ".join(f"'{p}'" for p in upstream_set)

    return f"""
    WITH disclosure_info AS (
{disclosure_union}
    ),

    -- Pass 1: all (B, U) transitive relationships for our upstream packages
    transitive_deps AS (
        SELECT DISTINCT
            dep.Name               AS downstream_package,
            dep.Version            AS downstream_version,
            dep.Dependency.Name    AS upstream_package,
            dep.Dependency.Version AS resolved_upstream_version,
            dep.MinimumDepth       AS minimum_depth
        FROM {DEP_TABLE} dep
        WHERE dep.SnapshotAt        = @dep_snapshot
          AND dep.System            = 'NPM'
          AND dep.Dependency.System = 'NPM'
          AND dep.Dependency.Name   IN ({upstream_list})
          AND dep.MinimumDepth BETWEEN 2 AND {MAX_DEPTH}
    ),

    -- Pass 2: B's declared direct dependencies (to identify the intermediate X)
    direct_deps AS (
        SELECT DISTINCT
            d.Name            AS downstream_package,
            d.Version         AS downstream_version,
            d.Dependency.Name AS intermediate_package
        FROM {DEP_TABLE} d
        WHERE d.SnapshotAt        = @dep_snapshot
          AND d.System            = 'NPM'
          AND d.Dependency.System = 'NPM'
          AND d.MinimumDepth      = 1
    ),

    -- Pass 3: X's transitive path to each upstream U
    -- depth range 1 to MAX_DEPTH-1 (so 1 + x_depth = total depth of B->U)
    x_to_upstream AS (
        SELECT DISTINCT
            x.Name            AS intermediate_package,
            x.Dependency.Name AS upstream_package,
            x.MinimumDepth    AS x_depth
        FROM {DEP_TABLE} x
        WHERE x.SnapshotAt        = @dep_snapshot
          AND x.System            = 'NPM'
          AND x.Dependency.System = 'NPM'
          AND x.Dependency.Name   IN ({upstream_list})
          AND x.MinimumDepth BETWEEN 1 AND {MAX_DEPTH - 1}
    ),

    -- Join: find X for each (B, U) pair; keep shallowest (already guaranteed by
    -- minimum_depth filter), break alphabetical ties deterministically
    with_intermediate AS (
        SELECT
            td.downstream_package,
            td.downstream_version,
            td.upstream_package,
            td.resolved_upstream_version,
            td.minimum_depth,
            dd.intermediate_package,
            ROW_NUMBER() OVER (
                PARTITION BY td.downstream_package,
                             td.downstream_version,
                             td.upstream_package
                ORDER BY dd.intermediate_package
            ) AS rn
        FROM transitive_deps td
        INNER JOIN direct_deps dd
            ON  td.downstream_package = dd.downstream_package
            AND td.downstream_version = dd.downstream_version
        INNER JOIN x_to_upstream xtu
            ON  dd.intermediate_package  = xtu.intermediate_package
            AND td.upstream_package      = xtu.upstream_package
            AND xtu.x_depth              = td.minimum_depth - 1
    ),

    -- One intermediate per (B, version, U)
    one_intermediate AS (
        SELECT
            downstream_package,
            downstream_version,
            upstream_package,
            resolved_upstream_version,
            minimum_depth,
            intermediate_package
        FROM with_intermediate
        WHERE rn = 1
    ),

    -- Attach publication dates from PackageVersions
    with_dates AS (
        SELECT
            oi.downstream_package,
            oi.downstream_version,
            oi.upstream_package,
            oi.resolved_upstream_version,
            oi.minimum_depth,
            oi.intermediate_package,
            pv.UpstreamPublishedAt AS published_at
        FROM one_intermediate oi
        INNER JOIN {PV_TABLE} pv
            ON  oi.downstream_package = pv.Name
            AND oi.downstream_version = pv.Version
            AND pv.SnapshotAt         = @pv_snapshot
            AND pv.System             = 'NPM'
        WHERE pv.UpstreamPublishedAt IS NOT NULL
    ),

    -- Cross with disclosure info: one row per (B, vuln_id)
    with_vulns AS (
        SELECT
            di.vuln_id,
            di.upstream              AS upstream_package,
            di.disclosure_ts,
            di.last_vuln_version,
            di.fixed_version,
            wd.downstream_package,
            wd.downstream_version,
            wd.published_at,
            wd.minimum_depth,
            wd.intermediate_package,
            wd.resolved_upstream_version
        FROM with_dates wd
        INNER JOIN disclosure_info di
            ON wd.upstream_package = di.upstream
    ),

    -- Inclusion criterion: package must have had at least one version before disclosure
    packages_at_disclosure AS (
        SELECT DISTINCT vuln_id, upstream_package, downstream_package
        FROM with_vulns
        WHERE published_at < disclosure_ts
    ),

    -- Latest pre-disclosure version per (package, vuln) — the state at disclosure
    pre_disclosure AS (
        SELECT
            wv.vuln_id,
            wv.upstream_package,
            FORMAT_TIMESTAMP('%Y-%m-%d', wv.disclosure_ts) AS disclosure_date,
            wv.last_vuln_version,
            wv.fixed_version,
            wv.downstream_package,
            wv.downstream_version,
            wv.published_at,
            'pre_disclosure_latest'  AS version_role,
            wv.minimum_depth,
            wv.intermediate_package,
            wv.resolved_upstream_version,
            ROW_NUMBER() OVER (
                PARTITION BY wv.vuln_id, wv.upstream_package, wv.downstream_package
                ORDER BY wv.published_at DESC
            ) AS rn
        FROM with_vulns wv
        INNER JOIN packages_at_disclosure pad
            ON  wv.vuln_id           = pad.vuln_id
            AND wv.upstream_package  = pad.upstream_package
            AND wv.downstream_package = pad.downstream_package
        WHERE wv.published_at < wv.disclosure_ts
    ),

    -- All post-disclosure versions of qualifying packages
    post_disclosure AS (
        SELECT
            wv.vuln_id,
            wv.upstream_package,
            FORMAT_TIMESTAMP('%Y-%m-%d', wv.disclosure_ts) AS disclosure_date,
            wv.last_vuln_version,
            wv.fixed_version,
            wv.downstream_package,
            wv.downstream_version,
            wv.published_at,
            'post_disclosure'        AS version_role,
            wv.minimum_depth,
            wv.intermediate_package,
            wv.resolved_upstream_version
        FROM with_vulns wv
        INNER JOIN packages_at_disclosure pad
            ON  wv.vuln_id            = pad.vuln_id
            AND wv.upstream_package   = pad.upstream_package
            AND wv.downstream_package = pad.downstream_package
        WHERE wv.published_at >= wv.disclosure_ts
    )

    SELECT
        vuln_id, upstream_package, disclosure_date, last_vuln_version, fixed_version,
        downstream_package, downstream_version,
        published_at, version_role,
        minimum_depth, intermediate_package, resolved_upstream_version
    FROM pre_disclosure WHERE rn = 1

    UNION ALL

    SELECT
        vuln_id, upstream_package, disclosure_date, last_vuln_version, fixed_version,
        downstream_package, downstream_version,
        published_at, version_role,
        minimum_depth, intermediate_package, resolved_upstream_version
    FROM post_disclosure

    ORDER BY upstream_package, vuln_id, downstream_package, published_at
    """


def make_job_config(dep_snapshot, pv_snapshot, dry_run=False):
    config = bigquery.QueryJobConfig(
        dry_run=dry_run,
        use_legacy_sql=False,
        allow_large_results=True,
        query_parameters=[
            bigquery.ScalarQueryParameter("dep_snapshot", "TIMESTAMP", dep_snapshot),
            bigquery.ScalarQueryParameter("pv_snapshot",  "TIMESTAMP", pv_snapshot),
        ],
    )
    if not dry_run:
        config.maximum_bytes_billed = MAX_BYTES_BILLED
    return config


def stream_to_staging(client, query, dep_snapshot, pv_snapshot):
    """
    Run the live query and stream results row-by-row to the staging CSV.
    Writes a sentinel file on completion so re-runs skip BigQuery entirely.
    """
    ts_start = datetime.now().strftime("%H:%M:%S")
    print(f"[{ts_start}] Running live query and streaming results to staging CSV...")
    print(f"  Staging: {STAGING_PATH}")

    job = client.query(query, job_config=make_job_config(dep_snapshot, pv_snapshot, dry_run=False))

    staging_cols = OUTPUT_COLS + ["published_at_raw"]  # keep raw timestamp for processing

    with open(STAGING_PATH, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(OUTPUT_COLS)

        n = 0
        start = datetime.now()
        for row in job.result():
            published = row.published_at.isoformat() if row.published_at else ""
            writer.writerow([
                row.vuln_id,
                row.upstream_package,
                row.disclosure_date,
                row.last_vuln_version,
                row.fixed_version,
                row.downstream_package,
                row.downstream_version,
                published,
                row.version_role,
                row.minimum_depth,
                row.intermediate_package,
                row.resolved_upstream_version,
            ])
            n += 1
            if n % PROGRESS_INTERVAL == 0:
                elapsed = (datetime.now() - start).total_seconds()
                rate    = n / elapsed if elapsed > 0 else 0
                ts      = datetime.now().strftime("%H:%M:%S")
                print(f"  [{ts}] {n:,} rows streamed  ({rate:,.0f} rows/sec)")

    elapsed  = (datetime.now() - start).total_seconds()
    ts_end   = datetime.now().strftime("%H:%M:%S")
    print(f"  [{ts_end}] Done. {n:,} total rows in {elapsed/60:.1f} min ({n/elapsed:,.0f} rows/sec avg)")

    # Write sentinel — signals that staging is complete and BigQuery can be skipped
    with open(SENTINEL_PATH, "w") as f:
        f.write(f"complete: {n} rows\n")

    return n


def process_staging_to_output():
    """
    Read the completed staging CSV and write the final output.
    Prints a per-vulnerability summary.
    """
    print(f"\nProcessing staging CSV → {OUTPUT_PATH}")

    counts = {}  # vuln_id -> {packages, rows}

    with open(STAGING_PATH, "r", encoding="utf-8") as fin, \
         open(OUTPUT_PATH, "w", newline="", encoding="utf-8") as fout:

        reader = csv.DictReader(fin)
        writer = csv.DictWriter(fout, fieldnames=OUTPUT_COLS)
        writer.writeheader()

        for row in reader:
            writer.writerow(row)
            vid = row["vuln_id"]
            if vid not in counts:
                counts[vid] = {"packages": set(), "rows": 0}
            counts[vid]["packages"].add(row["downstream_package"])
            counts[vid]["rows"] += 1

    print("\n--- Summary by vulnerability ---")
    total_rows = 0
    all_packages = set()
    for c in PILOT_CANDIDATES:
        vid = c["vuln_id"]
        pkg = c["package"]
        if vid in counts:
            n_pkgs = len(counts[vid]["packages"])
            n_rows = counts[vid]["rows"]
            print(f"  {vid} ({pkg}): {n_pkgs:,} packages, {n_rows:,} rows")
            total_rows += n_rows
            all_packages.update(counts[vid]["packages"])
        else:
            print(f"  {vid} ({pkg}): 0 packages")

    print(f"\n  Total rows:             {total_rows:,}")
    print(f"  Unique downstream pkgs: {len(all_packages):,}  (across all vulnerabilities)")
    print(f"\nSaved: {OUTPUT_PATH}")


def main():
    # --- Check for completed staging file (skip BigQuery on re-run) ---
    if os.path.exists(SENTINEL_PATH):
        print(f"Staging file already complete (sentinel found: {SENTINEL_PATH})")
        print("Skipping BigQuery query — using existing staging CSV.\n")
        process_staging_to_output()
        return

    client = get_client()
    dep_snapshot, pv_snapshot = get_latest_snapshots(client)
    print()

    query = build_query()

    # --- Dry run: estimate cost before charging ---
    print("Running dry run to estimate scan cost...")
    dry_config = make_job_config(dep_snapshot, pv_snapshot, dry_run=True)
    dry_job    = client.query(query, job_config=dry_config)
    gb         = dry_job.total_bytes_processed / 1024 ** 3
    cost_usd   = (dry_job.total_bytes_processed / 1024 ** 4) * 5
    print(f"  Estimated scan: {gb:.1f} GB  (~${cost_usd:.2f} USD)")
    print(f"  Hard cap:       {MAX_BYTES_BILLED / 1024 ** 4:.0f} TB  (~${MAX_BYTES_BILLED / 1024 ** 4 * 5:.0f} USD max)")

    # --- Confirmation ---
    answer = input("\nProceed with live query? (yes/no): ").strip().lower()
    if answer != "yes":
        print("Aborted.")
        sys.exit(0)

    print()
    stream_to_staging(client, query, dep_snapshot, pv_snapshot)
    process_staging_to_output()


if __name__ == "__main__":
    main()
