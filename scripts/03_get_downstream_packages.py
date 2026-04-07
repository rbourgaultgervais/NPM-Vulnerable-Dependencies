"""
03_get_downstream_packages.py

For each pilot candidate vulnerability, queries the deps.dev BigQuery public
dataset to retrieve all downstream npm packages that:
  1. Declared a direct dependency on the upstream vulnerable package
  2. Had at least one version published BEFORE the vulnerability disclosure date
     (i.e., existed at the time of disclosure)

Inclusion criterion: exposure-based, not activity-based.
  - A downstream package is included if it existed at disclosure time.
  - Whether it was actually exposed (constraint intersects vulnerable range)
    is determined in script 04 using declared constraints from the npm registry.
  - Post-disclosure activity is a predictor variable, not an inclusion criterion.

Output: data/raw/downstream_packages.csv
Columns:
  vuln_id, upstream_package, disclosure_date, last_vuln_version, fixed_version,
  downstream_package, downstream_version, published_at

One row per (vuln_id, downstream_package, downstream_version).
Only downstream packages that had at least one version published before
disclosure are included — these are the packages that existed at disclosure time.
All their versions (pre and post disclosure) are returned for use in script 04.

Schema (confirmed):
  bigquery-public-data.deps_dev_v1.Dependencies
    SnapshotAt       TIMESTAMP
    System           STRING
    Name             STRING    downstream package name
    Version          STRING    downstream package version
    Dependency.Name  STRING    upstream package name
    MinimumDepth     INTEGER   (1 = direct)

  bigquery-public-data.deps_dev_v1.PackageVersions
    SnapshotAt           TIMESTAMP
    System               STRING
    Name                 STRING
    Version              STRING
    UpstreamPublishedAt  TIMESTAMP   publication date of this package version

Usage:
  python scripts/03_get_downstream_packages.py
"""

import os
import pandas as pd
from google.cloud import bigquery

PROJECT_ID = "npm-vuln-study"
DATASET = "bigquery-public-data.deps_dev_v1"
DEP_TABLE = f"`{DATASET}.Dependencies`"
PV_TABLE  = f"`{DATASET}.PackageVersions`"

# Pilot candidates — direct dependency scope only.
# Disclosure dates from OSV cache (published field).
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


def get_client():
    return bigquery.Client(project=PROJECT_ID)


def get_latest_snapshots(client):
    """
    Return the most recent snapshot date from each table independently.
    Dependencies and PackageVersions are loaded in the same daily batch but may
    have slightly different SnapshotAt timestamps. Using each table's own max
    prevents the all_versions join from silently returning zero rows.
    """
    print("  Fetching latest snapshot dates...")
    dep_snap = list(client.query(
        f"SELECT MAX(SnapshotAt) AS latest FROM {DEP_TABLE} WHERE System = 'NPM'"
    ).result())[0].latest
    pv_snap = list(client.query(
        f"SELECT MAX(SnapshotAt) AS latest FROM {PV_TABLE} WHERE System = 'NPM'"
    ).result())[0].latest
    print(f"  Dependencies snapshot:    {dep_snap}")
    print(f"  PackageVersions snapshot: {pv_snap}")
    return dep_snap, pv_snap


def query_downstream_for_vuln(client, upstream_package, disclosure_date, dep_snapshot, pv_snapshot):
    """
    Return all (downstream_package, downstream_version, published_at) rows where:
      - The downstream package declared a direct dependency on upstream_package
      - The downstream package had at least one version published before disclosure_date
        (it existed at disclosure time)

    To keep the result set manageable:
      - Pre-disclosure: only the LATEST version per package is returned.
        That is the state at disclosure — the version we check for exposure.
      - Post-disclosure: ALL versions are returned.
        These are candidates for the first safe release (the outcome variable).

    version_role column:
      'pre_disclosure_latest' — the latest version published before disclosure
      'post_disclosure'       — any version published on or after disclosure
    """
    query = f"""
    WITH direct_dependents AS (
        -- All (downstream_package, downstream_version) pairs that directly depend
        -- on the upstream package in the latest snapshot
        SELECT DISTINCT
            dep.Name    AS downstream_package,
            dep.Version AS downstream_version
        FROM {DEP_TABLE} dep
        WHERE dep.SnapshotAt = @dep_snapshot
          AND dep.System = 'NPM'
          AND dep.Dependency.System = 'NPM'
          AND dep.Dependency.Name = @upstream_package
          AND dep.MinimumDepth = 1
    ),
    all_versions AS (
        -- Publication dates for all versions of direct dependents.
        -- SnapshotAt filter is critical: without it BigQuery scans all snapshots.
        SELECT
            pv.Name                AS downstream_package,
            pv.Version             AS downstream_version,
            pv.UpstreamPublishedAt AS published_at
        FROM {PV_TABLE} pv
        INNER JOIN direct_dependents dd
            ON pv.Name    = dd.downstream_package
            AND pv.Version = dd.downstream_version
        WHERE pv.SnapshotAt = @pv_snapshot
          AND pv.System = 'NPM'
          AND pv.UpstreamPublishedAt IS NOT NULL
    ),
    packages_at_disclosure AS (
        -- Keep only packages that had at least one version before disclosure
        SELECT DISTINCT downstream_package
        FROM all_versions
        WHERE published_at < @disclosure_date
    ),
    pre_disclosure AS (
        -- Latest pre-disclosure version per package (state at disclosure)
        SELECT
            av.downstream_package,
            av.downstream_version,
            av.published_at,
            ROW_NUMBER() OVER (
                PARTITION BY av.downstream_package
                ORDER BY av.published_at DESC
            ) AS rn
        FROM all_versions av
        INNER JOIN packages_at_disclosure pad
            ON av.downstream_package = pad.downstream_package
        WHERE av.published_at < @disclosure_date
    ),
    post_disclosure AS (
        -- All post-disclosure versions of qualifying packages
        SELECT
            av.downstream_package,
            av.downstream_version,
            av.published_at
        FROM all_versions av
        INNER JOIN packages_at_disclosure pad
            ON av.downstream_package = pad.downstream_package
        WHERE av.published_at >= @disclosure_date
    )
    SELECT downstream_package, downstream_version, published_at,
           'pre_disclosure_latest' AS version_role
    FROM pre_disclosure
    WHERE rn = 1

    UNION ALL

    SELECT downstream_package, downstream_version, published_at,
           'post_disclosure' AS version_role
    FROM post_disclosure

    ORDER BY downstream_package, published_at
    """
    job_config = bigquery.QueryJobConfig(
        query_parameters=[
            bigquery.ScalarQueryParameter("dep_snapshot",     "TIMESTAMP", dep_snapshot),
            bigquery.ScalarQueryParameter("pv_snapshot",      "TIMESTAMP", pv_snapshot),
            bigquery.ScalarQueryParameter("upstream_package", "STRING",    upstream_package),
            bigquery.ScalarQueryParameter("disclosure_date",  "TIMESTAMP", f"{disclosure_date}T00:00:00Z"),
        ]
    )
    rows = list(client.query(query, job_config=job_config).result())
    return [
        {
            "downstream_package": row.downstream_package,
            "downstream_version": row.downstream_version,
            "published_at":       row.published_at.isoformat() if row.published_at else None,
            "version_role":       row.version_role,
        }
        for row in rows
    ]


def main():
    client = get_client()

    print("Getting latest snapshots...")
    dep_snapshot, pv_snapshot = get_latest_snapshots(client)
    print()

    # Cache results per (upstream_package, disclosure_date) to avoid re-querying
    # when the same package appears in multiple vulnerabilities with the same date
    query_cache = {}
    all_rows = []

    for c in PILOT_CANDIDATES:
        upstream       = c["package"]
        disclosure     = c["disclosure_date"]
        cache_key      = (upstream, disclosure)

        if cache_key not in query_cache:
            print(f"Querying: {c['vuln_id']} ({upstream}, disclosed {disclosure})")
            rows = query_downstream_for_vuln(client, upstream, disclosure, dep_snapshot, pv_snapshot)
            query_cache[cache_key] = rows
            n_pkgs = len({r["downstream_package"] for r in rows})
            print(f"  {n_pkgs} unique downstream packages, {len(rows)} package-version rows")
        else:
            rows = query_cache[cache_key]
            n_pkgs = len({r["downstream_package"] for r in rows})
            print(f"Reusing cached results for {c['vuln_id']} ({upstream}): "
                  f"{n_pkgs} packages, {len(rows)} rows")

        for row in rows:
            all_rows.append({
                "vuln_id":            c["vuln_id"],
                "upstream_package":   upstream,
                "disclosure_date":    disclosure,
                "last_vuln_version":  c["last_vuln_version"],
                "fixed_version":      c["fixed_version"],
                "downstream_package": row["downstream_package"],
                "downstream_version": row["downstream_version"],
                "published_at":       row["published_at"],
                "version_role":       row["version_role"],
            })

    df = pd.DataFrame(all_rows)

    print("\n--- Summary ---")
    for vuln_id in df["vuln_id"].unique():
        sub    = df[df["vuln_id"] == vuln_id]
        upstream = sub["upstream_package"].iloc[0]
        n_pkgs = sub["downstream_package"].nunique()
        n_rows = len(sub)
        print(f"  {vuln_id} ({upstream}): {n_pkgs} unique packages, {n_rows} package-version rows")
    print(f"  Total rows: {len(df)}")

    output_path = os.path.join(os.path.dirname(__file__), "..", "data", "raw", "downstream_packages.csv")
    df.to_csv(output_path, index=False)
    print(f"\nSaved to data/raw/downstream_packages.csv")


if __name__ == "__main__":
    main()
