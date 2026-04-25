"""
Regenerates the summary .txt from an existing final CSV.
Usage: python scripts/17_regenerate_summary.py
"""
import csv, os, sys
from collections import defaultdict
from datetime import date

OUTPUT_DIR = 'data/output'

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
        f"  Actually safe (locked >= fixed):         {len(safe_rows)} ({100*len(safe_rows)/assessable:.1f}%)" if assessable else "  Actually safe:    0 (n/a)",
        f"  Actually vulnerable (locked < fixed):    {len(vuln_rows)} ({100*len(vuln_rows)/assessable:.1f}%)" if assessable else "  Actually vulnerable: 0 (n/a)",
        f"  Version string unparseable:              {unparseable}",
        f"",
        f"Interpretation:",
        f"  Of disputed packages (semver_compat=1, no observed safe release),",
        f"  {100*len(safe_rows)/assessable:.1f}% were actually running the fixed version via lockfile." if assessable else "  No assessable packages.",
        f"  {100*len(vuln_rows)/assessable:.1f}% were still pinned to a vulnerable version." if assessable else "",
        f"  Note: assessable = packages with a committed lockfile containing the upstream package.",
        f"  Packages with no lockfile (64.4% of those with GitHub repos) have unknown runtime state.",
        f"",
        f"--- By vulnerability ---",
    ]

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
        lines.append(f"  {vuln_id} ({name}): {counts['total']} sampled, {assessable_v} assessable -> {pct}")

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
        lines.append(f"  {grp}: {counts['total']} sampled, {assessable_a} assessable -> {pct}")

    summary_text = '\n'.join(str(l) for l in lines)
    path = os.path.join(OUTPUT_DIR, f'17_lockfile_sample_{date_str}_summary.txt')
    with open(path, 'w', encoding='utf-8') as f:
        f.write(summary_text)
    print(f"Summary saved -> {path}")
    print()
    print(summary_text)


# Load final CSV
date_str = '2026-04-08'
final_csv = os.path.join(OUTPUT_DIR, f'17_lockfile_sample_{date_str}_final.csv')

rows = []
with open(final_csv, encoding='utf-8') as f:
    reader = csv.DictReader(f)
    for row in reader:
        rows.append(row)

print(f"Loaded {len(rows)} rows from {final_csv}\n")
write_summary(rows, date_str)
