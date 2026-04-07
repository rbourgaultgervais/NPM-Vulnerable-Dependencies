"""
01_query_osv_candidates.py

Queries the OSV API for vulnerabilities in known npm packages and filters
for good pilot candidates: clear affected + fixed version ranges.

Output: data/raw/osv_candidates.csv
"""

import requests
import pandas as pd
import json
import time
import sys
import os
sys.path.insert(0, os.path.dirname(__file__))
import cache

OSV_QUERY_URL = "https://api.osv.dev/v1/query"

# Well-known npm packages with documented vulnerability histories.
# These are starting candidates — the script will tell us which ones
# have clean affected/fixed ranges suitable for the pilot.
CANDIDATE_PACKAGES = [
    "lodash",
    "minimist",
    "node-fetch",
    "axios",
    "handlebars",
    "serialize-javascript",
    "glob-parent",
    "path-parse",
    "trim",
    "underscore",
    "moment",
    "marked",
    "validator",
    "express",
    "semver",
]


def query_osv(package_name):
    """Query OSV for all vulnerabilities affecting a given npm package."""
    cached = cache.get("osv", f"query__{package_name}")
    if cached is not None:
        return cached

    payload = {
        "package": {
            "name": package_name,
            "ecosystem": "npm"
        }
    }
    response = requests.post(OSV_QUERY_URL, json=payload)
    response.raise_for_status()
    vulns = response.json().get("vulns", [])
    cache.set("osv", f"query__{package_name}", vulns)
    return vulns


def extract_npm_ranges(vuln):
    """
    Extract affected and fixed versions from a vulnerability record.
    OSV uses SEMVER range type for npm packages.
    Events are sequential pairs: introduced -> fixed (or introduced -> last_affected).
    Returns a list of dicts, one per introduced/fixed pair.
    """
    ranges = []
    for affected in vuln.get("affected", []):
        pkg = affected.get("package", {})
        if pkg.get("ecosystem") != "npm":
            continue

        package_name = pkg.get("name")

        for r in affected.get("ranges", []):
            if r.get("type") not in ("SEMVER", "ECOSYSTEM"):
                continue

            # Events are sequential: collect introduced/fixed pairs
            introduced = None
            for event in r.get("events", []):
                if "introduced" in event:
                    introduced = event["introduced"]
                elif "fixed" in event and introduced is not None:
                    ranges.append({
                        "package": package_name,
                        "introduced": introduced,
                        "fixed": event["fixed"],
                        "has_fixed": True,
                    })
                    introduced = None  # reset for next pair
                elif "last_affected" in event and introduced is not None:
                    # No clean fixed version — note it but mark has_fixed=False
                    ranges.append({
                        "package": package_name,
                        "introduced": introduced,
                        "fixed": None,
                        "has_fixed": False,
                    })
                    introduced = None

    return ranges


def get_severity(vuln):
    """Extract severity label if available (CRITICAL/HIGH/MEDIUM/LOW)."""
    # GitHub Advisory Database stores severity in database_specific
    db_specific = vuln.get("database_specific", {})
    if "severity" in db_specific:
        return db_specific["severity"]
    # Fall back to checking affected entries
    for affected in vuln.get("affected", []):
        s = affected.get("database_specific", {}).get("severity")
        if s:
            return s
    return None


def main():
    rows = []

    for pkg in CANDIDATE_PACKAGES:
        print(f"Querying OSV for: {pkg}")
        try:
            vulns = query_osv(pkg)
        except Exception as e:
            print(f"  ERROR: {e}")
            continue

        print(f"  Found {len(vulns)} vulnerabilities")

        for vuln in vulns:
            vuln_id = vuln.get("id")
            published = vuln.get("published", "")[:10]  # date only
            summary = vuln.get("summary", "")
            severity = get_severity(vuln)
            aliases = vuln.get("aliases", [])
            cve = next((a for a in aliases if a.startswith("CVE-")), None)

            ranges = extract_npm_ranges(vuln)

            if not ranges:
                continue

            has_fixed = any(r["has_fixed"] for r in ranges)

            rows.append({
                "vuln_id": vuln_id,
                "cve": cve,
                "package": pkg,
                "published": published,
                "summary": summary[:120],
                "severity": severity,
                "num_ranges": len(ranges),
                "has_fixed_version": has_fixed,
                "ranges_json": json.dumps(ranges),
            })

        time.sleep(0.5)  # be polite to the API

    df = pd.DataFrame(rows)

    if df.empty:
        print("\nNo results found.")
        return

    # Filter to only vulnerabilities with at least one fixed version — these
    # are the ones where we can operationalize "compatible fix"
    clean = df[df["has_fixed_version"] == True].copy()

    print(f"\n--- Results ---")
    print(f"Total vulnerabilities found:         {len(df)}")
    print(f"With at least one fixed version:     {len(clean)}")

    # Show summary sorted by package then date
    display_cols = ["vuln_id", "cve", "package", "published", "severity", "summary"]
    print("\n" + clean[display_cols].sort_values(["package", "published"]).to_string(index=False))

    # Save full results
    output_path = "data/raw/osv_candidates.csv"
    clean.to_csv(output_path, index=False)
    print(f"\nSaved to {output_path}")


if __name__ == "__main__":
    main()
