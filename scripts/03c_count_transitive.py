"""
03c_count_transitive.py

Counts the number of distinct downstream npm packages that depend on each of
the 8 pilot upstream packages in the deps.dev BigQuery snapshot, broken down
by MinimumDepth (1 = direct, 2 = one hop, 3 = two hops, etc.).

Purpose: determine transitive dependent volumes before committing to the full
extract in 03d. Results are used to calibrate per-upstream sampling moduli so
that the full extract stays within the ~50k package target.

Protections:
  - Dry run first: reports estimated bytes scanned and cost before charging
  - Requires explicit confirmation to proceed
  - maximum_bytes_billed hard cap (8 TB = ~$40 maximum)
  - Single combined IN() query — one table scan for all upstream packages

Output:
  data/output/03c_transitive_counts_{date}.txt   human-readable summary
  data/output/03c_transitive_counts_{date}.csv   machine-readable rows

Usage:
  python scripts/03c_count_transitive.py
"""

import csv
import os
import sys
from datetime import date

from google.cloud import bigquery

PROJECT_ID = "npm-vuln-study"
DATASET    = "bigquery-public-data.deps_dev_v1"
DEP_TABLE  = f"`{DATASET}.Dependencies`"

# All unique upstream packages across the 8 pilot vulnerabilities
UPSTREAM_PACKAGES = ["axios", "moment", "minimist", "semver", "underscore"]

# Hard cap: query fails rather than charging more than this
MAX_BYTES_BILLED = 8 * 1024 ** 4  # 8 TB (~$40)

# Target number of transitive packages per upstream in the full extract (03d)
SAMPLE_TARGET = 10_000


def get_client():
    return bigquery.Client(project=PROJECT_ID)


def get_latest_dep_snapshot(client):
    """Fetch the most recent SnapshotAt from the Dependencies table."""
    print("Fetching latest Dependencies snapshot date...")
    query = f"SELECT MAX(SnapshotAt) AS latest FROM {DEP_TABLE} WHERE System = 'NPM'"
    snap = list(client.query(query).result())[0].latest
    print(f"  Snapshot: {snap}")
    return snap


def build_count_query():
    packages_literal = ", ".join(f"'{p}'" for p in UPSTREAM_PACKAGES)
    return f"""
    SELECT
        dep.Dependency.Name  AS upstream_package,
        dep.MinimumDepth     AS depth,
        COUNT(DISTINCT dep.Name) AS distinct_packages
    FROM {DEP_TABLE} dep
    WHERE dep.SnapshotAt        = @dep_snapshot
      AND dep.System            = 'NPM'
      AND dep.Dependency.System = 'NPM'
      AND dep.Dependency.Name IN ({packages_literal})
    GROUP BY dep.Dependency.Name, dep.MinimumDepth
    ORDER BY dep.Dependency.Name, dep.MinimumDepth
    """


def make_job_config(dep_snapshot, dry_run=False):
    config = bigquery.QueryJobConfig(
        dry_run=dry_run,
        query_parameters=[
            bigquery.ScalarQueryParameter("dep_snapshot", "TIMESTAMP", dep_snapshot),
        ],
    )
    # maximum_bytes_billed must be omitted entirely on dry runs — the API rejects None
    if not dry_run:
        config.maximum_bytes_billed = MAX_BYTES_BILLED
    return config


def main():
    client       = get_client()
    dep_snapshot = get_latest_dep_snapshot(client)
    query        = build_count_query()

    # --- Dry run: estimate cost before charging anything ---
    print("\nRunning dry run to estimate scan cost...")
    dry_job = client.query(query, job_config=make_job_config(dep_snapshot, dry_run=True))
    gb        = dry_job.total_bytes_processed / 1024 ** 3
    cost_usd  = (dry_job.total_bytes_processed / 1024 ** 4) * 5
    print(f"  Estimated scan: {gb:.1f} GB  (~${cost_usd:.2f} USD)")
    print(f"  Hard cap:       {MAX_BYTES_BILLED / 1024 ** 4:.0f} TB  (~${MAX_BYTES_BILLED / 1024 ** 4 * 5:.0f} USD max)")

    # --- Confirmation ---
    answer = input("\nProceed with live query? (yes/no): ").strip().lower()
    if answer != "yes":
        print("Aborted.")
        sys.exit(0)

    # --- Live query ---
    print("\nRunning live COUNT query...")
    rows = list(
        client.query(query, job_config=make_job_config(dep_snapshot, dry_run=False)).result()
    )
    print(f"  Done. {len(rows)} result rows returned.")

    # --- Organise results: upstream -> depth -> count ---
    counts = {}
    for row in rows:
        counts.setdefault(row.upstream_package, {})[row.depth] = row.distinct_packages

    # --- Build output ---
    today    = date.today().isoformat()
    csv_rows = []
    lines    = [
        f"Transitive dependent counts — {today}",
        f"Snapshot: {dep_snapshot}",
        f"Sample target per upstream (for 03d): {SAMPLE_TARGET:,}",
        "",
    ]

    for pkg in sorted(counts):
        depth_counts     = counts[pkg]
        total_transitive = sum(n for d, n in depth_counts.items() if d > 1)
        modulus          = max(1, round(total_transitive / SAMPLE_TARGET))
        approx_sample    = round(total_transitive / modulus)

        lines.append(f"=== {pkg} ===")
        for depth in sorted(depth_counts):
            label = "direct (depth 1)" if depth == 1 else f"depth {depth}"
            lines.append(f"  {label}: {depth_counts[depth]:,} packages")
            csv_rows.append({
                "upstream_package":   pkg,
                "depth":              depth,
                "distinct_packages":  depth_counts[depth],
            })

        if total_transitive > 0:
            lines.append(f"  ─")
            lines.append(f"  total transitive (depth > 1): {total_transitive:,}")
            lines.append(f"  recommended modulus for ~{SAMPLE_TARGET:,} sample: {modulus}  "
                         f"(~{approx_sample:,} packages)")
        else:
            lines.append("  (no transitive dependents found)")
        lines.append("")

    # --- Save ---
    out_dir  = os.path.join(os.path.dirname(__file__), "..", "data", "output")
    txt_path = os.path.join(out_dir, f"03c_transitive_counts_{today}.txt")
    csv_path = os.path.join(out_dir, f"03c_transitive_counts_{today}.csv")

    with open(txt_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))
    print(f"\nSaved: {txt_path}")

    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=["upstream_package", "depth", "distinct_packages"])
        writer.writeheader()
        writer.writerows(csv_rows)
    print(f"Saved: {csv_path}")

    print("\n--- Summary ---")
    for line in lines:
        print(line)


if __name__ == "__main__":
    main()
