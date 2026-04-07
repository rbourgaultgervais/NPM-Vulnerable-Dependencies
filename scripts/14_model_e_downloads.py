"""
14_model_e_downloads.py

Fetches two reputational pressure predictors for every package in primary_clean,
then runs Cox Model E and Model E-alt.

  Phase 1 — Pre-disclosure weekly downloads (npm downloads API, historical)
             Predictor: log(pre_disclosure_downloads + 1)   [Model E]

  Phase 2 — GitHub star count via deps.dev project endpoint (current snapshot)
             Predictor: log(github_stars + 1)               [Model E-alt]

Both phases cache every response to avoid re-fetching on reruns.
Terminal output: timestamped progress every BATCH_SIZE records.
Checkpoint CSVs saved every BATCH_SIZE records inside each phase.

Output files:
  data/processed/downloads_predictors.csv
  data/output/14_model_e_YYYY-MM-DD.txt

Runtime (first run, all cache misses):
  Phase 1: ~50 min   (~174k calls, 20 workers)
  Phase 2: ~90 min   (~100k packages x 3 calls, 20 workers)
  Cox models: < 1 min
"""

import os
import json
import time
import math
import numpy as np
import pandas as pd
import urllib.request
import urllib.error
import urllib.parse
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta, date
from lifelines import CoxPHFitter

# ── Configuration ─────────────────────────────────────────────────────────────

BASE_DIR  = os.path.join(os.path.dirname(__file__), "..")
DATA_DIR  = os.path.join(BASE_DIR, "data")
PROC_DIR  = os.path.join(DATA_DIR, "processed")
OUT_DIR   = os.path.join(DATA_DIR, "output")
BATCH_DIR = os.path.join(PROC_DIR, "model_e_batches")

CACHE_DL    = os.path.join(DATA_DIR, "cache", "npm_downloads")
CACHE_STARS = os.path.join(DATA_DIR, "cache", "deps_dev_stars")

for d in [PROC_DIR, OUT_DIR, BATCH_DIR, CACHE_DL, CACHE_STARS]:
    os.makedirs(d, exist_ok=True)

WORKERS    = 20
BATCH_SIZE = 5000
TIMEOUT    = 15  # seconds per HTTP request

DISCLOSURE_DATES = {
    "GHSA-4w2v-q235-vp99": date(2021, 1,  4),
    "GHSA-8hfj-j24r-96c4": date(2022, 4,  4),
    "GHSA-c2qf-rxjj-qqgw": date(2023, 6, 21),
    "GHSA-cf4h-3jhx-xvhq": date(2021, 5,  6),
    "GHSA-cph5-m8f7-6c5x": date(2021, 9,  1),
    "GHSA-vh95-rmgr-6w4m": date(2020, 4,  3),
    "GHSA-wc69-rhjr-hc9g": date(2022, 7,  6),
    "GHSA-xvch-5gv4-984h": date(2022, 3, 18),
}

# ── Helpers ───────────────────────────────────────────────────────────────────

def ts():
    return datetime.now().strftime("%H:%M:%S")

def pkg_safe(name):
    """Filesystem-safe package name (handles scoped packages like @babel/core)."""
    return name.replace("@", "AT").replace("/", "__")

def week_before(d):
    """7-day window ending the day before d. Returns (start_str, end_str)."""
    end   = d - timedelta(days=1)
    start = end - timedelta(days=6)
    return start.strftime("%Y-%m-%d"), end.strftime("%Y-%m-%d")

def http_get(url, timeout=TIMEOUT):
    with urllib.request.urlopen(url, timeout=timeout) as r:
        return json.loads(r.read())

# ── Phase 1: npm pre-disclosure downloads ─────────────────────────────────────

def fetch_downloads(pkg, vuln_id):
    """
    Fetch pre-disclosure weekly downloads from the npm downloads API.
    Returns {pre_disclosure_downloads: int, downloads_missing: 0|1}.
    Cached at CACHE_DL/{pkg_safe}_{start}_{end}.json.
    downloads_missing=1 means API error or 404 (treat value as 0 = low/unknown).
    """
    disclosure  = DISCLOSURE_DATES[vuln_id]
    start, end  = week_before(disclosure)
    cache_path  = os.path.join(CACHE_DL, f"{pkg_safe(pkg)}_{start}_{end}.json")

    if os.path.exists(cache_path):
        with open(cache_path) as f:
            raw = json.load(f)
    else:
        period = f"{start}:{end}"
        url    = (
            f"https://api.npmjs.org/downloads/point/{period}/"
            f"{urllib.parse.quote(pkg, safe='')}"
        )
        try:
            raw = http_get(url)
        except urllib.error.HTTPError:
            raw = {"error": "http_error", "downloads": 0}
        except Exception as e:
            raw = {"error": str(e), "downloads": None}
        with open(cache_path, "w") as f:
            json.dump(raw, f)

    if "error" in raw or raw.get("downloads") is None:
        return {"pre_disclosure_downloads": 0, "downloads_missing": 1}
    return {"pre_disclosure_downloads": int(raw["downloads"]), "downloads_missing": 0}


def run_phase1(pairs):
    """
    Fetch downloads for all (pkg, vuln_id) pairs with WORKERS threads.
    Saves a checkpoint CSV every BATCH_SIZE completions.
    Returns dict keyed by (pkg, vuln_id).
    """
    print(f"\n[{ts()}] ── Phase 1: npm pre-disclosure downloads ──────────────────")
    print(f"[{ts()}] {len(pairs):,} unique (package, vuln_id) pairs | {WORKERS} workers")
    print(f"[{ts()}] Checkpoint every {BATCH_SIZE:,} | cache: {CACHE_DL}")

    results    = {}
    done       = 0
    batch_rows = []

    with ThreadPoolExecutor(max_workers=WORKERS) as ex:
        future_map = {ex.submit(fetch_downloads, pkg, vid): (pkg, vid) for pkg, vid in pairs}
        for future in as_completed(future_map):
            pkg, vid = future_map[future]
            try:
                row = future.result()
            except Exception:
                row = {"pre_disclosure_downloads": 0, "downloads_missing": 1}

            results[(pkg, vid)] = row
            batch_rows.append({"downstream_package": pkg, "vuln_id": vid, **row})
            done += 1

            if done % BATCH_SIZE == 0 or done == len(pairs):
                batch_n = math.ceil(done / BATCH_SIZE)
                path    = os.path.join(BATCH_DIR, f"phase1_batch_{batch_n:04d}.csv")
                pd.DataFrame(batch_rows).to_csv(path, index=False)
                batch_rows = []
                n_ok      = sum(1 for r in results.values() if r["downloads_missing"] == 0)
                n_missing = done - n_ok
                print(
                    f"[{ts()}] Phase 1: {done:,}/{len(pairs):,} ({100*done/len(pairs):.1f}%)"
                    f"  ok={n_ok:,}  missing={n_missing:,}  batch {batch_n:04d} saved",
                    flush=True,
                )

    print(f"[{ts()}] Phase 1 complete.")
    return results


# ── Phase 2: GitHub stars via deps.dev ────────────────────────────────────────

def fetch_stars(pkg):
    """
    Three-step GitHub star lookup via deps.dev:
      1. Package endpoint  -> default version string
      2. Version endpoint  -> SOURCE_REPO project id
      3. Project endpoint  -> starsCount
    Returns {github_stars: int|None, stars_missing: 0|1}.
    Cached at CACHE_STARS/{pkg_safe}.json.
    stars_missing=1 means no GitHub link found or any step failed.
    """
    cache_path = os.path.join(CACHE_STARS, f"{pkg_safe(pkg)}.json")

    if os.path.exists(cache_path):
        with open(cache_path) as f:
            return json.load(f)

    result  = {"github_stars": None, "stars_missing": 1}
    enc_pkg = urllib.parse.quote(pkg, safe="")

    try:
        # Step 1: find default (or last) version
        pkg_data = http_get(
            f"https://api.deps.dev/v3alpha/systems/npm/packages/{enc_pkg}"
        )
        versions = pkg_data.get("versions", [])
        default  = next((v for v in versions if v.get("isDefault")), None)
        if not default:
            default = versions[-1] if versions else None
        if not default:
            raise ValueError("no version")
        ver_str = default["versionKey"]["version"]

        # Step 2: find SOURCE_REPO on GitHub
        enc_ver  = urllib.parse.quote(ver_str, safe="")
        ver_data = http_get(
            f"https://api.deps.dev/v3alpha/systems/npm/packages/{enc_pkg}/versions/{enc_ver}"
        )
        project_id = next(
            (
                rp["projectKey"]["id"]
                for rp in ver_data.get("relatedProjects", [])
                if rp.get("relationType") == "SOURCE_REPO"
                and "github.com" in rp.get("projectKey", {}).get("id", "")
            ),
            None,
        )
        if not project_id:
            raise ValueError("no GitHub SOURCE_REPO")

        # Step 3: starsCount
        enc_proj  = urllib.parse.quote(project_id, safe="")
        proj_data = http_get(
            f"https://api.deps.dev/v3alpha/projects/{enc_proj}"
        )
        result = {
            "github_stars": int(proj_data.get("starsCount", 0)),
            "stars_missing": 0,
        }

    except Exception:
        result = {"github_stars": None, "stars_missing": 1}

    with open(cache_path, "w") as f:
        json.dump(result, f)

    return result


def run_phase2(packages):
    """
    Fetch GitHub stars for all unique downstream packages.
    Saves a checkpoint CSV every BATCH_SIZE completions.
    Returns dict keyed by package name.
    """
    print(f"\n[{ts()}] ── Phase 2: GitHub stars via deps.dev ─────────────────────")
    print(f"[{ts()}] {len(packages):,} unique packages | {WORKERS} workers")
    print(f"[{ts()}] 3 API calls per package on cache miss | cache: {CACHE_STARS}")

    results    = {}
    done       = 0
    batch_rows = []

    with ThreadPoolExecutor(max_workers=WORKERS) as ex:
        future_map = {ex.submit(fetch_stars, pkg): pkg for pkg in packages}
        for future in as_completed(future_map):
            pkg = future_map[future]
            try:
                row = future.result()
            except Exception:
                row = {"github_stars": None, "stars_missing": 1}

            results[pkg] = row
            batch_rows.append({"downstream_package": pkg, **row})
            done += 1

            if done % BATCH_SIZE == 0 or done == len(packages):
                batch_n = math.ceil(done / BATCH_SIZE)
                path    = os.path.join(BATCH_DIR, f"phase2_batch_{batch_n:04d}.csv")
                pd.DataFrame(batch_rows).to_csv(path, index=False)
                batch_rows = []
                n_found   = sum(1 for r in results.values() if r["stars_missing"] == 0)
                n_missing = done - n_found
                print(
                    f"[{ts()}] Phase 2: {done:,}/{len(packages):,} ({100*done/len(packages):.1f}%)"
                    f"  found={n_found:,}  no_link={n_missing:,}  batch {batch_n:04d} saved",
                    flush=True,
                )

    print(f"[{ts()}] Phase 2 complete.")
    return results


# ── Cox models ────────────────────────────────────────────────────────────────

MODEL_A_COLS = [
    "semver_compatible",
    "constraint_restrictiveness",
    "days_since_last_pre_release",
    "n_pre_disclosure_versions",
]


def run_cox(df_fit, extra_col, label, out):
    """
    Fit stratified (vuln_id), clustered (downstream_package) Cox model.
    Writes full summary + concordance to out (file object).
    Returns fitted CoxPHFitter.
    """
    df_fit = df_fit.dropna(subset=MODEL_A_COLS + [extra_col, "survival_time_days", "event"])
    n        = len(df_fit)
    n_events = int(df_fit["event"].sum())

    out.write(f"\n{'='*70}\n")
    out.write(f"  {label}\n")
    out.write(f"{'='*70}\n")
    out.write(f"  N = {n:,}  |  events = {n_events:,} ({100*n_events/n:.1f}%)\n\n")

    cph = CoxPHFitter()
    cph.fit(
        df_fit,
        duration_col="survival_time_days",
        event_col="event",
        formula=" + ".join(MODEL_A_COLS + [extra_col]),
        strata="vuln_id",
        cluster_col="downstream_package",
        robust=True,
    )
    cph.print_summary(file=out, decimals=3)
    out.write(f"\n  Concordance: {cph.concordance_index_:.3f}\n")
    return cph


# ── Main ──────────────────────────────────────────────────────────────────────

def main():
    t_start   = time.time()
    today     = datetime.now().strftime("%Y-%m-%d")
    out_path  = os.path.join(OUT_DIR,  f"14_model_e_{today}.txt")
    pred_path = os.path.join(PROC_DIR, "downloads_predictors.csv")

    print(f"[{ts()}] Script 14 — Model E (reputational pressure)")
    print(f"[{ts()}] Loading primary_clean.csv ...", flush=True)
    df = pd.read_csv(os.path.join(PROC_DIR, "primary_clean.csv"))
    print(f"[{ts()}] {len(df):,} rows | {df['downstream_package'].nunique():,} unique packages")

    # ── Phase 1 ───────────────────────────────────────────────────────────────
    pairs      = list(df[["downstream_package", "vuln_id"]].drop_duplicates()
                        .itertuples(index=False, name=None))
    dl_results = run_phase1(pairs)

    # ── Phase 2 ───────────────────────────────────────────────────────────────
    packages      = list(df["downstream_package"].unique())
    stars_results = run_phase2(packages)

    # ── Merge predictors ──────────────────────────────────────────────────────
    print(f"\n[{ts()}] Merging predictors and saving ...", flush=True)
    pred_rows = []
    for pkg, vid in pairs:
        dl = dl_results.get((pkg, vid), {"pre_disclosure_downloads": 0, "downloads_missing": 1})
        st = stars_results.get(pkg,     {"github_stars": None, "stars_missing": 1})
        pred_rows.append({
            "downstream_package":       pkg,
            "vuln_id":                  vid,
            "pre_disclosure_downloads": dl["pre_disclosure_downloads"],
            "downloads_missing":        dl["downloads_missing"],
            "github_stars":             st["github_stars"],
            "stars_missing":            st["stars_missing"],
        })
    pred_df = pd.DataFrame(pred_rows)
    pred_df.to_csv(pred_path, index=False)
    print(f"[{ts()}] Saved: {pred_path}")

    # Descriptive summary
    n_dl_ok  = (pred_df["downloads_missing"] == 0).sum()
    n_dl_mis = (pred_df["downloads_missing"] == 1).sum()
    n_st_ok  = (pred_df["stars_missing"]     == 0).sum()
    n_st_mis = (pred_df["stars_missing"]     == 1).sum()
    med_dl   = pred_df.loc[pred_df["downloads_missing"] == 0, "pre_disclosure_downloads"].median()
    med_st   = pred_df.loc[pred_df["stars_missing"]     == 0, "github_stars"].median()

    print(f"[{ts()}] Downloads: {n_dl_ok:,} ok | {n_dl_mis:,} missing | median {med_dl:,.0f}")
    print(f"[{ts()}] Stars:     {n_st_ok:,} found | {n_st_mis:,} no GitHub link | median {med_st:.0f}")

    # ── Cox models ────────────────────────────────────────────────────────────
    print(f"\n[{ts()}] Fitting Cox models ...", flush=True)

    df_merged = df.merge(
        pred_df[["downstream_package", "vuln_id",
                 "pre_disclosure_downloads", "downloads_missing",
                 "github_stars", "stars_missing"]],
        on=["downstream_package", "vuln_id"],
        how="left",
    )
    df_merged["log_downloads"] = np.log1p(df_merged["pre_disclosure_downloads"].fillna(0))
    df_merged["log_stars"]     = np.log1p(df_merged["github_stars"].fillna(0))

    # Model E  — all rows (downloads_missing treated as 0 = low/unknown)
    df_e     = df_merged.copy()
    # Model E-alt — restrict to packages with a confirmed GitHub link
    df_e_alt = df_merged[df_merged["stars_missing"] == 0].copy()

    with open(out_path, "w", encoding="utf-8") as out:
        out.write(f"Script 14 — Model E (reputational pressure)\n")
        out.write(f"Run date: {today}\n")
        out.write(f"Primary dataset: primary_clean.csv ({len(df):,} rows)\n\n")

        out.write("Downloads summary:\n")
        out.write(f"  ok (confirmed value):  {n_dl_ok:,}\n")
        out.write(f"  missing (0=low/unknown): {n_dl_mis:,}\n")
        out.write(f"  Median (ok rows):       {med_dl:,.0f} downloads/week\n\n")

        out.write("GitHub stars summary:\n")
        out.write(f"  packages with GitHub link:    {n_st_ok:,}\n")
        out.write(f"  packages without GitHub link: {n_st_mis:,}\n")
        out.write(f"  Median (found rows):          {med_st:.0f} stars\n\n")

        cph_e     = run_cox(df_e,     "log_downloads", "Model E  — log(pre_disclosure_downloads + 1)", out)
        cph_e_alt = run_cox(df_e_alt, "log_stars",     "Model E-alt — log(github_stars + 1)",         out)

        # Side-by-side comparison
        out.write(f"\n{'='*70}\n")
        out.write("  COMPARISON SUMMARY\n")
        out.write(f"{'='*70}\n")
        out.write(f"  {'Covariate':<35} {'Model E HR':>12} {'Model E-alt HR':>14}\n")
        out.write(f"  {'':-<35} {'':-<12} {'':-<14}\n")
        e_sum     = cph_e.summary
        e_alt_sum = cph_e_alt.summary
        for cov in dict.fromkeys(list(e_sum.index) + list(e_alt_sum.index)):
            hr_e     = f"{e_sum.loc[cov, 'exp(coef)']:.3f}"     if cov in e_sum.index     else "—"
            hr_e_alt = f"{e_alt_sum.loc[cov, 'exp(coef)']:.3f}" if cov in e_alt_sum.index else "—"
            out.write(f"  {cov:<35} {hr_e:>12} {hr_e_alt:>14}\n")
        out.write(
            f"\n  Concordance: Model E = {cph_e.concordance_index_:.3f}"
            f" | Model E-alt = {cph_e_alt.concordance_index_:.3f}\n"
        )

    elapsed = (time.time() - t_start) / 60
    print(f"\n[{ts()}] ── Done ─────────────────────────────────────────────────────")
    print(f"[{ts()}] Total elapsed: {elapsed:.1f} min")
    print(f"[{ts()}] Results:    {out_path}")
    print(f"[{ts()}] Predictors: {pred_path}")


if __name__ == "__main__":
    main()
