"""
09c_bigquery_snapshot_frequency.py

Checks the cadence of SnapshotAt dates in the deps.dev BigQuery Dependencies
table for NPM packages.

Purpose: bound the timing error introduced by using BigQuery snapshot-resolved
versions (resolved_upstream_version) instead of npm packument dates for safe
release detection. If snapshots are weekly, the max timing error is ~7 days.
If daily, ~1 day.

This query scans only distinct SnapshotAt values — essentially free (a few KB).

Output:
  terminal summary of snapshot dates and gaps
  data/output/09c_snapshot_frequency_<date>.txt
"""

import os
import sys
from datetime import datetime

from google.cloud import bigquery

PROJECT_ID = "npm-vuln-study"
DATASET    = "bigquery-public-data.deps_dev_v1"
DEP_TABLE  = f"`{DATASET}.Dependencies`"

MAX_BYTES_BILLED = 1 * 1024 ** 3  # 1 GB hard cap — this query should be near-zero

base_dir   = os.path.join(os.path.dirname(__file__), "..")
output_dir = os.path.join(base_dir, "data", "output")
os.makedirs(output_dir, exist_ok=True)
date_str    = datetime.now().strftime("%Y-%m-%d")
output_path = os.path.join(output_dir, f"09c_snapshot_frequency_{date_str}.txt")


QUERY = f"""
SELECT DISTINCT
    DATE(SnapshotAt) AS snapshot_date
FROM {DEP_TABLE}
WHERE System = 'NPM'
ORDER BY snapshot_date
"""


def main():
    client = bigquery.Client(project=PROJECT_ID)

    # --- Dry run ---
    print("Running dry run...")
    dry_config = bigquery.QueryJobConfig(dry_run=True)
    dry_job    = client.query(QUERY, job_config=dry_config)
    bytes_est  = dry_job.total_bytes_processed
    cost_est   = (bytes_est / 1024 ** 4) * 5
    print(f"  Estimated scan: {bytes_est / 1024 / 1024:.2f} MB  (~${cost_est:.4f} USD)")

    answer = input("\nProceed with live query? (yes/no): ").strip().lower()
    if answer != "yes":
        print("Aborted.")
        sys.exit(0)

    # --- Live query ---
    print("\nRunning live query...")
    live_config = bigquery.QueryJobConfig(maximum_bytes_billed=MAX_BYTES_BILLED)
    rows = list(client.query(QUERY, job_config=live_config).result())
    print(f"  {len(rows)} distinct snapshot dates returned.")

    dates = [row.snapshot_date for row in rows]

    lines = []
    def p(text=""):
        print(text)
        lines.append(str(text))

    p(f"BigQuery deps.dev snapshot frequency — {date_str}")
    p(f"Total distinct snapshot dates: {len(dates)}")
    p()

    if len(dates) >= 2:
        first = dates[0]
        last  = dates[-1]
        total_days  = (last - first).days
        gaps = [(dates[i+1] - dates[i]).days for i in range(len(dates) - 1)]
        min_gap  = min(gaps)
        max_gap  = max(gaps)
        mean_gap = sum(gaps) / len(gaps)

        p(f"First snapshot: {first}")
        p(f"Last snapshot:  {last}")
        p(f"Total span:     {total_days} days")
        p()
        p(f"Gap between consecutive snapshots:")
        p(f"  min:  {min_gap} day(s)")
        p(f"  max:  {max_gap} day(s)")
        p(f"  mean: {mean_gap:.1f} day(s)")
        p()

        # Distribution of gap sizes
        from collections import Counter
        gap_dist = Counter(gaps)
        p("Gap distribution:")
        for gap_size in sorted(gap_dist):
            count = gap_dist[gap_size]
            p(f"  {gap_size} day(s): {count} occurrences")
        p()

        p("Implication for timing error:")
        p(f"  Max error from snapshot timing = {max_gap} day(s)")
        p(f"  For a survival analysis with median times in the hundreds of days,")
        p(f"  a {max_gap}-day timing error is {'negligible' if max_gap <= 7 else 'material'}.")

    p()
    p("All snapshot dates:")
    for d in dates:
        p(f"  {d}")

    with open(output_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))
    print(f"\nOutput saved: {output_path}")


if __name__ == "__main__":
    main()
