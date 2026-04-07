"""
03b_flag_malicious.py

For each unique downstream package in exposure_cases.csv, queries OSV for
MAL- prefixed records to identify malicious or compromised packages.

Two subtypes:
  is_malicious   = 1: package was malicious by design (typosquats, embedded malware, etc.)
  is_compromised = 1: legitimate package later hijacked or taken over by an attacker

Both are excluded from clean datasets; retained with flags in full datasets.

Output: data/processed/malicious_flags.csv
Columns: downstream_package, is_malicious, is_compromised, mal_vuln_ids

Uses OSV /v1/querybatch endpoint (500 packages per request).
Per-package results cached to data/cache/osv/query__{package}.json.
Batch-level checkpoint saved after each batch — restarts skip completed batches.
"""

import os
import sys
import json
import csv
import time
import requests
from datetime import datetime

sys.path.insert(0, os.path.dirname(__file__))
import cache

# ── Paths ────────────────────────────────────────────────────────────────────
base_dir        = os.path.join(os.path.dirname(__file__), "..")
processed_dir   = os.path.join(base_dir, "data", "processed")
output_path     = os.path.join(processed_dir, "malicious_flags.csv")
checkpoint_path = os.path.join(processed_dir, "03b_checkpoint.json")

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
BATCH_SIZE    = 500

# Keywords that suggest a package was compromised (legitimate, then hijacked)
# rather than malicious by design
COMPROMISED_KEYWORDS = [
    "compromised", "hijack", "takeover", "take over", "taken over",
    "unauthorized", "unauthorised", "account", "stolen", "injected",
    "legitimate", "existing package", "supply chain attack",
]


# ── Classification ────────────────────────────────────────────────────────────

def classify_mal_record(vuln):
    """
    Given an OSV MAL- record, return 'compromised' or 'malicious'.
    Looks at summary + first 300 words of details.
    """
    summary = vuln.get("summary", "")
    details = vuln.get("details", "")
    text = (summary + " " + " ".join(details.split()[:300])).lower()
    for kw in COMPROMISED_KEYWORDS:
        if kw in text:
            return "compromised"
    return "malicious"


# ── OSV batch query ───────────────────────────────────────────────────────────

def fetch_osv_batch(packages):
    """
    Query OSV /v1/querybatch for a list of package names.
    Returns a list of result dicts (one per package, in order).
    Each result: {"vulns": [...]} or {} if no vulns found.
    """
    queries = [{"package": {"name": pkg, "ecosystem": "npm"}} for pkg in packages]
    resp = requests.post(OSV_BATCH_URL, json={"queries": queries}, timeout=60)
    resp.raise_for_status()
    return resp.json().get("results", [{}] * len(packages))


# ── Checkpoint helpers ────────────────────────────────────────────────────────

def load_checkpoint():
    if os.path.exists(checkpoint_path):
        with open(checkpoint_path, encoding="utf-8") as f:
            return json.load(f)
    return {"completed_batches": []}


def save_checkpoint(data):
    with open(checkpoint_path, "w", encoding="utf-8") as f:
        json.dump(data, f)


# ── Main ──────────────────────────────────────────────────────────────────────

def main():
    # Load unique downstream packages
    import pandas as pd
    df = pd.read_csv(os.path.join(processed_dir, "exposure_cases.csv"))
    all_packages = sorted(df["downstream_package"].unique().tolist())
    print(f"Unique downstream packages: {len(all_packages):,}")

    # Build batches
    batches = [all_packages[i:i + BATCH_SIZE]
               for i in range(0, len(all_packages), BATCH_SIZE)]
    print(f"Batches: {len(batches)} × up to {BATCH_SIZE} packages")

    # Load checkpoint
    checkpoint = load_checkpoint()
    completed = set(checkpoint["completed_batches"])
    print(f"Already completed: {len(completed)}/{len(batches)} batches\n")

    # Phase 1: fetch OSV data for uncached packages, batch by batch
    for batch_idx, batch_pkgs in enumerate(batches):
        batch_label = f"batch_{batch_idx:03d}"
        if batch_label in completed:
            continue

        # Check which packages in this batch are already cached
        uncached = [pkg for pkg in batch_pkgs
                    if cache.get("osv", f"query__{pkg}") is None]

        ts = datetime.now().strftime("%H:%M:%S")
        print(f"[{ts}] Batch {batch_idx+1}/{len(batches)} — "
              f"{len(batch_pkgs)} packages, {len(uncached)} need fetching...")

        if uncached:
            try:
                results = fetch_osv_batch(uncached)
                for pkg, result in zip(uncached, results):
                    vulns = result.get("vulns", [])
                    cache.set("osv", f"query__{pkg}", vulns)
                time.sleep(0.3)  # be polite to the API
            except Exception as e:
                print(f"  ERROR fetching batch: {e} — will retry on next run")
                continue

        completed.add(batch_label)
        checkpoint["completed_batches"] = list(completed)
        save_checkpoint(checkpoint)

    # Phase 2: process all cached results, find MAL- records
    print(f"\nAll batches fetched. Processing cached results...")

    flagged = {}  # pkg -> {"is_malicious": 0/1, "is_compromised": 0/1, "mal_vuln_ids": [...]}

    for i, pkg in enumerate(all_packages):
        if (i + 1) % 10000 == 0:
            ts = datetime.now().strftime("%H:%M:%S")
            print(f"  [{ts}] {i+1:,}/{len(all_packages):,} packages scanned...")

        vulns = cache.get("osv", f"query__{pkg}")
        if not vulns:
            continue

        mal_records = [v for v in vulns if v.get("id", "").startswith("MAL-")]
        if not mal_records:
            continue

        is_malicious   = 0
        is_compromised = 0
        mal_ids = []

        for v in mal_records:
            mal_ids.append(v["id"])
            classification = classify_mal_record(v)
            if classification == "compromised":
                is_compromised = 1
            else:
                is_malicious = 1

        flagged[pkg] = {
            "is_malicious":   is_malicious,
            "is_compromised": is_compromised,
            "mal_vuln_ids":   "|".join(mal_ids),
        }

    # Write output
    print(f"\nFlagged packages: {len(flagged):,}")
    mal_count  = sum(1 for v in flagged.values() if v["is_malicious"])
    comp_count = sum(1 for v in flagged.values() if v["is_compromised"])
    both_count = sum(1 for v in flagged.values() if v["is_malicious"] and v["is_compromised"])
    print(f"  is_malicious=1:   {mal_count:,}")
    print(f"  is_compromised=1: {comp_count:,}")
    print(f"  both flags:       {both_count:,}")

    with open(output_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=["downstream_package", "is_malicious",
                                               "is_compromised", "mal_vuln_ids"])
        writer.writeheader()
        for pkg, flags in sorted(flagged.items()):
            writer.writerow({"downstream_package": pkg, **flags})

    print(f"\nSaved to {output_path}")

    # Show a few examples
    if flagged:
        print("\nSample flagged packages:")
        for pkg, flags in list(flagged.items())[:10]:
            label = "COMPROMISED" if flags["is_compromised"] else "MALICIOUS"
            print(f"  [{label}] {pkg}  —  {flags['mal_vuln_ids']}")


if __name__ == "__main__":
    main()
