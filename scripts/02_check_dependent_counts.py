"""
02_check_dependent_counts.py

For each confirmed pilot candidate vulnerability, fetches the fixed version
from OSV, then queries deps.dev for direct dependent counts on the last
vulnerable version of the upstream package.

This tells us how many downstream packages we'd be working with per vulnerability
— helping us decide if any candidates are too large or too small for the pilot.

Output: printed table + data/raw/candidate_dependent_counts.csv
"""

import requests
import pandas as pd
import time
import sys
import os
sys.path.insert(0, os.path.dirname(__file__))
import cache
import semver_utils

OSV_VULN_URL = "https://api.osv.dev/v1/vulns/{}"
DEPS_DEV_DEPENDENTS = "https://api.deps.dev/v3alpha/systems/npm/packages/{}/versions/{}:dependents"
NPM_REGISTRY = "https://registry.npmjs.org/{}"

# Confirmed pilot candidates
CANDIDATES = [
    {"vuln_id": "GHSA-c2qf-rxjj-qqgw", "package": "semver"},
    {"vuln_id": "GHSA-xvch-5gv4-984h", "package": "minimist"},
    {"vuln_id": "GHSA-vh95-rmgr-6w4m", "package": "minimist"},
    {"vuln_id": "GHSA-hxcc-f52p-wc94", "package": "serialize-javascript"},
    {"vuln_id": "GHSA-w5p7-h5w8-2hfq", "package": "trim"},
    {"vuln_id": "GHSA-hj48-42vr-x3v9", "package": "path-parse"},
    {"vuln_id": "GHSA-wc69-rhjr-hc9g", "package": "moment"},
    {"vuln_id": "GHSA-8hfj-j24r-96c4", "package": "moment"},
    {"vuln_id": "GHSA-cph5-m8f7-6c5x", "package": "axios"},
    {"vuln_id": "GHSA-4w2v-q235-vp99", "package": "axios"},
    {"vuln_id": "GHSA-cf4h-3jhx-xvhq", "package": "underscore"},
]


def get_fixed_version(vuln_id, package_name):
    """
    Fetch the highest fixed version for a given vulnerability and package from OSV.
    Uses the highest fixed version across all affected ranges — this targets the
    most recent branch where a fix was released, where most active dependents live.
    """
    vuln = cache.get("osv", vuln_id)
    if vuln is None:
        r = requests.get(OSV_VULN_URL.format(vuln_id))
        r.raise_for_status()
        vuln = r.json()
        cache.set("osv", vuln_id, vuln)

    fixed_versions = []
    for affected in vuln.get("affected", []):
        pkg = affected.get("package", {})
        if pkg.get("ecosystem") != "npm" or pkg.get("name") != package_name:
            continue
        for range_entry in affected.get("ranges", []):
            if range_entry.get("type") not in ("SEMVER", "ECOSYSTEM"):
                continue
            for event in range_entry.get("events", []):
                if "fixed" in event:
                    fixed_versions.append(event["fixed"])

    return semver_utils.highest_fixed_version(fixed_versions)


def get_versions_for_package(package_name):
    """Get all versions of a package from the npm registry."""
    data = cache.get("npm_registry", package_name)
    if data is None:
        r = requests.get(NPM_REGISTRY.format(package_name))
        r.raise_for_status()
        data = r.json()
        cache.set("npm_registry", package_name, data)
    return list(data.get("versions", {}).keys())


def get_last_vulnerable_version(all_versions, fixed_version):
    """
    Find the last version strictly less than fixed_version in semver order.
    Uses semver comparison, not registry insertion order.
    """
    return semver_utils.last_version_before(all_versions, fixed_version)


def get_direct_dependent_count(package_name, version):
    """Query deps.dev for direct dependent count of a specific package version."""
    cache_key = f"{package_name}__{version}"
    data = cache.get("deps_dev", cache_key)
    if data is None:
        url = DEPS_DEV_DEPENDENTS.format(package_name, version)
        r = requests.get(url)
        if r.status_code != 200:
            return None, None
        data = r.json()
        cache.set("deps_dev", cache_key, data)
    return data.get("directDependentCount"), data.get("dependentCount")


def main():
    rows = []

    for c in CANDIDATES:
        vuln_id = c["vuln_id"]
        package = c["package"]
        print(f"Processing {vuln_id} ({package})...")

        # Step 1: get fixed version from OSV
        fixed = get_fixed_version(vuln_id, package)
        if not fixed:
            print(f"  Could not find fixed version — skipping")
            continue
        print(f"  Fixed version: {fixed}")
        time.sleep(0.3)

        # Step 2: get all versions from npm registry
        all_versions = get_versions_for_package(package)

        # Step 3: find last vulnerable version (one before fixed)
        last_vuln = get_last_vulnerable_version(all_versions, fixed)
        query_version = last_vuln if last_vuln else fixed
        print(f"  Last vulnerable version: {query_version}")
        time.sleep(0.3)

        # Step 4: get direct dependent count from deps.dev
        direct_count, total_count = get_direct_dependent_count(package, query_version)
        print(f"  Direct dependents: {direct_count}  |  Total (inc. transitive): {total_count}")

        rows.append({
            "vuln_id": vuln_id,
            "package": package,
            "fixed_version": fixed,
            "queried_version": query_version,
            "direct_dependent_count": direct_count,
            "total_dependent_count": total_count,
        })

        time.sleep(0.5)

    df = pd.DataFrame(rows)

    print("\n--- Summary ---")
    print(df[["vuln_id", "package", "fixed_version", "direct_dependent_count", "total_dependent_count"]]
          .sort_values("direct_dependent_count", ascending=False)
          .to_string(index=False))

    output_path = "data/raw/candidate_dependent_counts.csv"
    df.to_csv(output_path, index=False)
    print(f"\nSaved to {output_path}")


if __name__ == "__main__":
    main()
