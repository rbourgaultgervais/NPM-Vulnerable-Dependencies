#!/usr/bin/env python3
"""
Script 17: GitHub Lockfile Sample Validation
=============================================
Samples 500 disputed packages (semver_compatible=1, event=0 in primary_clean.csv),
fetches their package-lock.json from GitHub, and checks whether the upstream package
was actually pinned to a vulnerable or safe version at runtime.

This validates the declared-constraint vs. runtime-resolution gap identified in the
professor's feedback. See CONTEXT/improvements/post_defense_improvements.md for context.

Sampling design:
- Stratified by vulnerability (equal allocation: ~62 per vuln)
- Within each stratum: 60% active (days_since_last_pre_release <= 365), 40% dormant
- Practice packages already excluded by primary_clean

Output:
- data/output/17_lockfile_sample_YYYY-MM-DD_batch_NNN.csv  (per batch)
- data/output/17_lockfile_sample_YYYY-MM-DD_final.csv      (consolidated)
- data/output/17_lockfile_sample_YYYY-MM-DD_summary.txt    (bias estimate)

Usage:
    python scripts/17_lockfile_sample.py

GitHub token (recommended — raises rate limit from 60 to 5000 req/hour):
    set GITHUB_TOKEN=your_token_here   (Windows)
    export GITHUB_TOKEN=your_token     (Unix)
"""

import base64
import csv
import json
import os
import random
import re
import sys
import time
from collections import defaultdict
from datetime import datetime, date

import requests

# ── Configuration ─────────────────────────────────────────────────────────────

TARGET_PER_VULN    = 62          # ~500 total across 8 vulnerabilities
ACTIVE_THRESHOLD   = 365         # days — "active" if last release within this window
ACTIVE_FRACTION    = 0.60        # 60% active, 40% dormant within each stratum
BATCH_SIZE         = 50          # save to disk every N packages processed
RANDOM_SEED        = 42

INPUT_FILE         = 'data/processed/primary_clean.csv'
CACHE_DIR          = 'data/cache/npm_registry'
OUTPUT_DIR         = 'data/output'

GITHUB_TOKEN       = os.environ.get('GITHUB_TOKEN', '')
GITHUB_API         = 'https://api.github.com'
REQUEST_DELAY      = 0.5         # seconds between API calls (conservative)

# ── Helpers ───────────────────────────────────────────────────────────────────

def ts():
    return datetime.now().strftime('%Y-%m-%d %H:%M:%S')

def today_str():
    return date.today().strftime('%Y-%m-%d')

def pkg_to_filename(pkg):
    """Convert npm package name to cache filename."""
    if pkg.startswith('@'):
        pkg = 'AT' + pkg[1:]
    return pkg.replace('/', '__') + '.json'

def parse_github_url(repo_field):
    """Extract owner/repo from a repository field value. Returns None if not GitHub."""
    if not repo_field:
        return None
    url = repo_field.get('url', '') if isinstance(repo_field, dict) else str(repo_field)
    # Normalise: remove git+, .git, trailing slashes
    url = url.strip().rstrip('/')
    url = re.sub(r'^git\+', '', url)
    url = re.sub(r'\.git$', '', url)
    # Match github.com/owner/repo (ignore subdirectories like /tree/master/packages/foo)
    m = re.search(r'github\.com[/:]([^/]+)/([^/#\s]+)', url)
    if not m:
        return None
    return f"{m.group(1)}/{m.group(2)}"

def parse_semver(v):
    """Parse a semver string into a comparable tuple. Returns None on failure."""
    v = re.sub(r'^[^0-9]*', '', v.split('-')[0].split('+')[0])
    parts = v.split('.')
    try:
        return tuple(int(p) for p in parts[:3])
    except ValueError:
        return None

def version_is_safe(locked_version, fixed_version):
    """Return True if locked_version >= fixed_version."""
    lv = parse_semver(locked_version)
    fv = parse_semver(fixed_version)
    if lv is None or fv is None:
        return None   # unparseable
    return lv >= fv

def get_github_url_from_cache(pkg):
    """Read the repository field from cached packument. Returns owner/repo or None."""
    fpath = os.path.join(CACHE_DIR, pkg_to_filename(pkg))
    if not os.path.exists(fpath):
        return None
    try:
        with open(fpath, encoding='utf-8') as f:
            data = json.load(f)
        return parse_github_url(data.get('repository'))
    except Exception:
        return None

# ── GitHub API ────────────────────────────────────────────────────────────────

def make_session():
    s = requests.Session()
    if GITHUB_TOKEN:
        s.headers['Authorization'] = f'token {GITHUB_TOKEN}'
    s.headers['Accept'] = 'application/vnd.github.v3+json'
    s.headers['User-Agent'] = 'npm-vuln-study-17'
    return s

def get_default_branch(session, owner_repo):
    """Return default branch name, or None if repo not found/accessible."""
    url = f"{GITHUB_API}/repos/{owner_repo}"
    try:
        r = session.get(url, timeout=10)
        if r.status_code == 200:
            return r.json().get('default_branch', 'main')
        return None
    except Exception:
        return None

def fetch_lockfile(session, owner_repo, branch):
    """
    Fetch package-lock.json from the repo root.
    Returns parsed JSON dict, or None if not found / not parseable.
    """
    url = f"{GITHUB_API}/repos/{owner_repo}/contents/package-lock.json?ref={branch}"
    try:
        r = session.get(url, timeout=10)
        if r.status_code != 200:
            return None
        content_b64 = r.json().get('content', '')
        content = base64.b64decode(content_b64).decode('utf-8', errors='replace')
        return json.loads(content)
    except Exception:
        return None

def extract_locked_version(lockfile, upstream_package):
    """
    Extract the locked version of upstream_package from a parsed package-lock.json.
    Handles lockfileVersion 1, 2, and 3.
    Returns version string or None.
    """
    if not lockfile:
        return None

    lv = lockfile.get('lockfileVersion', 1)

    # v3 (npm 7+): packages map uses 'node_modules/{pkg}' keys
    if lv >= 3:
        packages = lockfile.get('packages', {})
        key = f'node_modules/{upstream_package}'
        entry = packages.get(key)
        if entry:
            return entry.get('version')

    # v1/v2: dependencies map uses package names directly
    deps = lockfile.get('dependencies', {})
    entry = deps.get(upstream_package)
    if entry:
        return entry.get('version')

    # v2 has both packages and dependencies — already tried dependencies above
    # try packages map as fallback for v2
    if lv == 2:
        packages = lockfile.get('packages', {})
        key = f'node_modules/{upstream_package}'
        entry = packages.get(key)
        if entry:
            return entry.get('version')

    return None

# ── Sampling ──────────────────────────────────────────────────────────────────

def load_disputed(input_file):
    """Load all semver_compatible=1, event=0 rows from primary_clean.csv."""
    rows = []
    with open(input_file, encoding='utf-8') as f:
        reader = csv.DictReader(f)
        for row in reader:
            if row['semver_compatible'] == '1' and row['event'] == '0':
                rows.append(row)
    return rows

def build_sample(disputed, target_per_vuln, active_threshold, active_fraction, seed):
    """
    Stratified sample: equal allocation per vulnerability,
    oversampling active packages within each stratum.
    Returns list of rows.
    """
    random.seed(seed)

    by_vuln = defaultdict(lambda: {'active': [], 'dormant': []})
    for row in disputed:
        days = float(row['days_since_last_pre_release'])
        bucket = 'active' if days <= active_threshold else 'dormant'
        by_vuln[row['vuln_id']][bucket].append(row)

    n_active  = round(target_per_vuln * active_fraction)
    n_dormant = target_per_vuln - n_active

    sample = []
    for vuln_id, buckets in by_vuln.items():
        active_draw  = random.sample(buckets['active'],  min(n_active,  len(buckets['active'])))
        dormant_draw = random.sample(buckets['dormant'], min(n_dormant, len(buckets['dormant'])))
        draw = active_draw + dormant_draw
        sample.extend(draw)
        print(f"  {vuln_id}: {len(active_draw)} active + {len(dormant_draw)} dormant = {len(draw)}")

    return sample

# ── Output ────────────────────────────────────────────────────────────────────

OUTPUT_FIELDS = [
    'downstream_package', 'vuln_id', 'upstream_package',
    'fixed_version', 'declared_constraint', 'days_since_last_pre_release',
    'activity_group', 'github_url',
    'repo_found', 'lockfile_found', 'lockfile_version',
    'locked_version', 'locked_is_safe', 'locked_is_vulnerable',
    'notes'
]

def batch_path(date_str, batch_num):
    return os.path.join(OUTPUT_DIR, f'17_lockfile_sample_{date_str}_batch_{batch_num:03d}.csv')

def final_path(date_str):
    return os.path.join(OUTPUT_DIR, f'17_lockfile_sample_{date_str}_final.csv')

def summary_path(date_str):
    return os.path.join(OUTPUT_DIR, f'17_lockfile_sample_{date_str}_summary.txt')

def save_batch(rows, date_str, batch_num):
    path = batch_path(date_str, batch_num)
    with open(path, 'w', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(f, fieldnames=OUTPUT_FIELDS)
        writer.writeheader()
        writer.writerows(rows)
    print(f"[{ts()}] Batch {batch_num:03d} saved → {path}")

def save_final(all_rows, date_str):
    path = final_path(date_str)
    with open(path, 'w', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(f, fieldnames=OUTPUT_FIELDS)
        writer.writeheader()
        writer.writerows(all_rows)
    print(f"[{ts()}] Final CSV saved → {path}")

def write_summary(all_rows, date_str):
    total        = len(all_rows)
    repo_found   = sum(1 for r in all_rows if r['repo_found'] == 'yes')
    lock_found   = sum(1 for r in all_rows if r['lockfile_found'] == 'yes')
    pkg_found    = sum(1 for r in all_rows if r['locked_version'] not in ('', None))
    safe_rows    = [r for r in all_rows if r['locked_is_safe'] == 'yes']
    vuln_rows    = [r for r in all_rows if r['locked_is_vulnerable'] == 'yes']
    unparseable  = sum(1 for r in all_rows if r['locked_is_safe'] == 'unparseable')

    assessable   = len(safe_rows) + len(vuln_rows)

    lines = [
        f"Script 17 — Lockfile Sample Summary",
        f"Run date: {date_str}",
        f"{'='*60}",
        f"",
        f"Sample size:          {total}",
        f"Repo found on GitHub: {repo_found} ({100*repo_found/total:.1f}%)",
        f"Lockfile found:       {lock_found} ({100*lock_found/total:.1f}%)",
        f"Upstream pkg in lock: {pkg_found} ({100*pkg_found/total:.1f}%)",
        f"",
        f"Of {assessable} assessable packages (locked version parseable):",
        f"  Actually safe (locked >= fixed):         {len(safe_rows)} ({100*len(safe_rows)/assessable:.1f}%)" if assessable else "  Actually safe (locked >= fixed):         0 (n/a)",
        f"  Actually vulnerable (locked < fixed):    {len(vuln_rows)} ({100*len(vuln_rows)/assessable:.1f}%)" if assessable else "  Actually vulnerable (locked < fixed):    0 (n/a)",
        f"  Version string unparseable:              {unparseable}",
        f"",
        f"Interpretation:",
        f"  Of disputed packages (semver_compat=1, no observed safe release),",
        f"  {100*len(safe_rows)/assessable:.1f}% were actually running the fixed version via lockfile" if assessable else "  No assessable packages.",
        f"  {100*len(vuln_rows)/assessable:.1f}% were still pinned to a vulnerable version." if assessable else "",
        f"",
        f"--- By vulnerability ---",
    ]

    from collections import defaultdict
    by_vuln = defaultdict(lambda: {'safe': 0, 'vuln': 0, 'total': 0})
    for r in all_rows:
        v = r['vuln_id']
        by_vuln[v]['total'] += 1
        if r['locked_is_safe'] == 'yes':
            by_vuln[v]['safe'] += 1
        elif r['locked_is_vulnerable'] == 'yes':
            by_vuln[v]['vuln'] += 1

    VULN_NAMES = {
        'GHSA-4w2v-q235-vp99': 'axios',
        'GHSA-8hfj-j24r-96c4': 'moment',
        'GHSA-c2qf-rxjj-qqgw': 'semver',
        'GHSA-cf4h-3jhx-xvhq': 'underscore',
        'GHSA-cph5-m8f7-6c5x': 'axios',
        'GHSA-vh95-rmgr-6w4m': 'minimist',
        'GHSA-wc69-rhjr-hc9g': 'moment',
        'GHSA-xvch-5gv4-984h': 'minimist',
    }

    for vuln_id, counts in sorted(by_vuln.items()):
        assessable_v = counts['safe'] + counts['vuln']
        pct = f"{100*counts['safe']/assessable_v:.1f}% safe" if assessable_v else "n/a"
        name = VULN_NAMES.get(vuln_id, '?')
        lines.append(f"  {vuln_id} ({name}): {counts['total']} sampled, {assessable_v} assessable → {pct}")

    lines += [
        f"",
        f"--- By activity group ---",
    ]
    by_act = defaultdict(lambda: {'safe': 0, 'vuln': 0, 'total': 0})
    for r in all_rows:
        a = r['activity_group']
        by_act[a]['total'] += 1
        if r['locked_is_safe'] == 'yes':
            by_act[a]['safe'] += 1
        elif r['locked_is_vulnerable'] == 'yes':
            by_act[a]['vuln'] += 1

    for grp, counts in sorted(by_act.items()):
        assessable_a = counts['safe'] + counts['vuln']
        pct = f"{100*counts['safe']/assessable_a:.1f}% safe" if assessable_a else "n/a"
        lines.append(f"  {grp}: {counts['total']} sampled, {assessable_a} assessable → {pct}")

    summary_text = '\n'.join(lines)
    path = summary_path(date_str)
    with open(path, 'w', encoding='utf-8') as f:
        f.write(summary_text)
    print(f"\n[{ts()}] Summary saved → {path}")
    print(f"\n{'='*60}")
    print(summary_text)

# ── Main ──────────────────────────────────────────────────────────────────────

def load_already_processed(date_str):
    """Load downstream_package names already in a previous final CSV."""
    path = final_path(date_str)
    if not os.path.exists(path):
        return set()
    seen = set()
    with open(path, encoding='utf-8') as f:
        reader = csv.DictReader(f)
        for row in reader:
            seen.add(row['downstream_package'])
    return seen

def main():
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument('--extend', metavar='YYYY-MM-DD',
                        help='Extend an existing run: load final CSV from that date, '
                             'skip already-processed packages, append new results.')
    parser.add_argument('--seed', type=int, default=RANDOM_SEED,
                        help=f'Random seed for sampling (default {RANDOM_SEED})')
    parser.add_argument('--target', type=int, default=TARGET_PER_VULN,
                        help=f'Target packages per vulnerability (default {TARGET_PER_VULN})')
    args = parser.parse_args()

    date_str = today_str()
    os.makedirs(OUTPUT_DIR, exist_ok=True)

    if not GITHUB_TOKEN:
        print(f"[{ts()}] WARNING: No GITHUB_TOKEN set. Rate limit is 60 req/hour.")
        print(f"          Set GITHUB_TOKEN environment variable for 5,000 req/hour.")
        print()

    # ── Load previous results if extending ───────────────────────────────────
    prior_rows = []
    already_seen = set()
    if args.extend:
        prior_path = final_path(args.extend)
        if not os.path.exists(prior_path):
            print(f"[{ts()}] ERROR: --extend file not found: {prior_path}")
            sys.exit(1)
        with open(prior_path, encoding='utf-8') as f:
            reader = csv.DictReader(f)
            for row in reader:
                prior_rows.append(row)
                already_seen.add(row['downstream_package'])
        print(f"[{ts()}] Extending run from {args.extend}: {len(prior_rows)} prior results loaded.")
        print(f"[{ts()}] {len(already_seen)} packages already processed — will skip these.\n")

    # ── Load and sample ───────────────────────────────────────────────────────
    print(f"[{ts()}] Loading disputed packages from {INPUT_FILE} ...")
    disputed = load_disputed(INPUT_FILE)
    # Exclude already-processed packages
    if already_seen:
        disputed = [r for r in disputed if r['downstream_package'] not in already_seen]
        print(f"[{ts()}] {len(disputed)} disputed packages remaining after excluding prior sample.")
    else:
        print(f"[{ts()}] {len(disputed)} disputed packages loaded.")

    print(f"\n[{ts()}] Building stratified sample (target ~{args.target} per vulnerability) ...")
    sample = build_sample(disputed, args.target, ACTIVE_THRESHOLD, ACTIVE_FRACTION, args.seed)
    print(f"[{ts()}] Sample size: {len(sample)} packages.\n")

    # ── Filter to packages with GitHub URLs ───────────────────────────────────
    print(f"[{ts()}] Resolving GitHub URLs from packument cache ...")
    enriched = []
    no_url = 0
    for row in sample:
        url = get_github_url_from_cache(row['downstream_package'])
        if url:
            enriched.append((row, url))
        else:
            no_url += 1

    print(f"[{ts()}] GitHub URL found: {len(enriched)} | No URL: {no_url}\n")

    # ── Fetch lockfiles ───────────────────────────────────────────────────────
    session = make_session()
    all_results = []
    batch_buffer = []
    batch_num = 1
    api_calls = 0

    print(f"[{ts()}] Starting GitHub lockfile fetch for {len(enriched)} packages ...")
    print(f"         Saving every {BATCH_SIZE} packages. Delay: {REQUEST_DELAY}s between calls.\n")

    for i, (row, github_url) in enumerate(enriched, 1):
        pkg           = row['downstream_package']
        vuln_id       = row['vuln_id']
        upstream      = row['upstream_package']
        fixed_version = row['fixed_version']
        days          = float(row['days_since_last_pre_release'])
        activity_grp  = 'active' if days <= ACTIVE_THRESHOLD else 'dormant'

        result = {
            'downstream_package':       pkg,
            'vuln_id':                  vuln_id,
            'upstream_package':         upstream,
            'fixed_version':            fixed_version,
            'declared_constraint':      row['declared_constraint'],
            'days_since_last_pre_release': row['days_since_last_pre_release'],
            'activity_group':           activity_grp,
            'github_url':               github_url,
            'repo_found':               'no',
            'lockfile_found':           'no',
            'lockfile_version':         '',
            'locked_version':           '',
            'locked_is_safe':           '',
            'locked_is_vulnerable':     '',
            'notes':                    '',
        }

        # Step 1: get default branch
        time.sleep(REQUEST_DELAY)
        branch = get_default_branch(session, github_url)
        api_calls += 1

        if not branch:
            result['notes'] = 'repo not found or private'
            print(f"  [{i:>3}/{len(enriched)}] {pkg[:45]:<45} repo not found")
        else:
            result['repo_found'] = 'yes'

            # Step 2: fetch lockfile
            time.sleep(REQUEST_DELAY)
            lockfile = fetch_lockfile(session, github_url, branch)
            api_calls += 1

            if lockfile is None:
                result['notes'] = 'no package-lock.json at repo root'
                print(f"  [{i:>3}/{len(enriched)}] {pkg[:45]:<45} no lockfile")
            else:
                result['lockfile_found']   = 'yes'
                result['lockfile_version'] = str(lockfile.get('lockfileVersion', '?'))

                locked_ver = extract_locked_version(lockfile, upstream)

                if locked_ver is None:
                    result['notes'] = f'{upstream} not found in lockfile'
                    print(f"  [{i:>3}/{len(enriched)}] {pkg[:45]:<45} lockfile found, {upstream} not in it")
                else:
                    result['locked_version'] = locked_ver
                    is_safe = version_is_safe(locked_ver, fixed_version)

                    if is_safe is None:
                        result['locked_is_safe']       = 'unparseable'
                        result['locked_is_vulnerable'] = 'unparseable'
                        result['notes'] = f'locked={locked_ver}, fixed={fixed_version}, version parse failed'
                        print(f"  [{i:>3}/{len(enriched)}] {pkg[:45]:<45} locked={locked_ver} (unparseable)")
                    elif is_safe:
                        result['locked_is_safe']       = 'yes'
                        result['locked_is_vulnerable'] = 'no'
                        result['notes'] = f'locked={locked_ver} >= fixed={fixed_version} → functionally safe'
                        print(f"  [{i:>3}/{len(enriched)}] {pkg[:45]:<45} SAFE   locked={locked_ver} >= {fixed_version}")
                    else:
                        result['locked_is_safe']       = 'no'
                        result['locked_is_vulnerable'] = 'yes'
                        result['notes'] = f'locked={locked_ver} < fixed={fixed_version} → still exposed'
                        print(f"  [{i:>3}/{len(enriched)}] {pkg[:45]:<45} VULN   locked={locked_ver} <  {fixed_version}")

        all_results.append(result)
        batch_buffer.append(result)

        # Save batch
        if len(batch_buffer) >= BATCH_SIZE:
            save_batch(batch_buffer, date_str, batch_num)
            batch_num += 1
            batch_buffer = []
            print(f"[{ts()}] API calls so far: {api_calls}\n")

    # Save any remaining
    if batch_buffer:
        save_batch(batch_buffer, date_str, batch_num)

    # Also record packages with no GitHub URL as skipped rows
    print(f"\n[{ts()}] {no_url} packages had no GitHub URL — excluded from lockfile check.")
    print(f"[{ts()}] Total API calls: {api_calls}")

    # ── Merge with prior results if extending ─────────────────────────────────
    combined = prior_rows + all_results
    if prior_rows:
        print(f"[{ts()}] Merged: {len(prior_rows)} prior + {len(all_results)} new = {len(combined)} total.")

    # ── Final output ──────────────────────────────────────────────────────────
    save_final(combined, date_str)
    write_summary(combined, date_str)

if __name__ == '__main__':
    main()
