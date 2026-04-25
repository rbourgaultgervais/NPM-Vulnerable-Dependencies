# Persistence of Exposure to Vulnerable Dependencies in npm

**CS208 Mini-PhD Project - Bishop's University, Winter 2026**  
**Author:** Raphael Bourgault-Gervais

This repository packages the materials referenced in the final thesis submission,
including the submitted PDF, the analysis scripts, the processed datasets needed
for reproduction, and the generated figures/results.

## Included materials

- `Persistence of Exposure to Vulnerable Dependencies in npm.pdf`: final revised thesis PDF
- `Persistence of Exposure to Vulnerable Dependencies in npm_pre revision.pdf`: archived pre-revision PDF
- `scripts/`: numbered analysis pipeline scripts
- `data/processed/`: processed datasets required to reproduce figures and model outputs
- `data/output/`: generated figures, Cox model tables, descriptive outputs, and checks

## Post-Defense transparency materials

The final PDF includes a small post-defense revision addressing the paper's main measurement
limitation: declared dependency constraints versus effective installed resolution. To keep the
GitHub version fully transparent, this repository also includes the validation materials used
for that revision:

- `scripts/17_lockfile_sample.py`: draws a stratified sample of disputed direct cases and
  checks committed GitHub lockfiles against the fixed upstream version
- `scripts/17_regenerate_summary.py`: rebuilds the lockfile validation summary from the
  consolidated CSV output
- `data/output/17_lockfile_sample_2026-04-08_final.csv`: consolidated package-level results
- `data/output/17_lockfile_sample_2026-04-08_summary.txt`: headline validation results
- `data/output/17_lockfile_sample_2026-04-08_batch_*.csv`: per-batch outputs retained for
  auditability

These materials are supplementary. They are not required to reproduce the core direct or
transitive survival analyses, but they document the additional evidence used in the final PDF.

## Research question

The central question is: **what predicts the time from vulnerability disclosure to first
safe downstream release in npm?**

The study covers 174,438 direct exposure cases across 8 npm vulnerabilities and a
secondary exploratory extension of 135,383 analytic depth-2 transitive exposure cases.
The main finding is that most exposed packages never published a safe release within the
observation window, and maintainer activity is the strongest observed predictor of
remediation timing.

## Quick start

1. Create and activate a Python virtual environment.
2. Install dependencies:

```bash
pip install -r requirements.txt
```

3. Reproduce the main figures from the included processed datasets:

```bash
python scripts/07b_figures.py
python scripts/13b_figures.py
```

The processed data included in `data/processed/` is sufficient to reproduce the reported
figures and Cox model outputs without re-running the full raw-data collection pipeline.

## Repository structure

```text
.
|- README.md
|- requirements.txt
|- CITATION.cff
|- Persistence of Exposure to Vulnerable Dependencies in npm.pdf
|- scripts/
`- data/
   |- processed/
   `- output/
```

## Reproducing the figures

**Figure 1 - KM survival curves by vulnerability**

```bash
python scripts/07b_figures.py
```

- Reads: `data/processed/primary_clean.csv`
- Writes: `data/output/07b_fig1_km_by_vuln_<date>.png`

**Figure 2 - KM survival curves by activity level**

```bash
python scripts/07b_figures.py
```

- Reads: `data/processed/primary_clean.csv`
- Writes: `data/output/07b_fig2_km_by_activity_<date>.png`

**Figure 3 - KM survival curves for transitive cases**

```bash
python scripts/13b_figures.py
```

- Reads: `data/processed/transitive_cases.csv` and `data/processed/primary_clean.csv`
- Writes: `data/output/13b_fig3_km_transitive_<date>.png`

## Full pipeline

Run the scripts in numerical order for complete reproduction from raw sources:

| Script | Purpose | Main output |
|---|---|---|
| `01` | Query OSV for vulnerability candidates | candidate list |
| `02` | Validate downstream dependent counts via deps.dev API | count checks |
| `03` | Retrieve direct downstream packages from BigQuery | `downstream_packages.csv` |
| `03b` | Flag malicious packages | `malicious_flags.csv` |
| `03c` | Count transitive downstream packages per upstream | transitive counts |
| `03d` | Retrieve depth-2 transitive packages from BigQuery | `downstream_packages_transitive.csv` |
| `04` | Check exposure and safe release for direct packages | `exposure_cases.csv` |
| `05` | Compute package-level predictors | `predictors.csv` |
| `06` | Build final analysis datasets | `primary_clean.csv`, `primary_full.csv`, `extended_clean.csv`, `extended_full.csv` |
| `07` | Descriptive stats, KM analysis, log-rank tests, Cox Models A-D | outputs in `data/output/` |
| `07b` | Generate Figures 1 and 2 | PNG files in `data/output/` |
| `08` | Maintainer count diagnostic | outputs in `data/output/` |
| `08b` | Multi-maintainer event-rate analysis | outputs in `data/output/` |
| `08c` | Maintainer/activity independence check | outputs in `data/output/` |
| `09` | Transitive descriptive sanity check | outputs in `data/output/` |
| `09b` | Dormancy check by depth | outputs in `data/output/` |
| `10` | Phase 0 transitive preprocessing | `x_safe_dates.csv` |
| `11` | Phase 1 transitive exposure detection | `transitive_exposure_pairs.csv` |
| `12` | Phase 2 transitive safe release detection | `transitive_cases.csv` |
| `13` | Cox model on the transitive dataset | outputs in `data/output/` |
| `13b` | Activity gradient check and Figure 3 | outputs in `data/output/` |
| `14` | Exploratory downloads-based extension | outputs in `data/output/` |
| `17` | Post-defense GitHub lockfile validation sample | `17_lockfile_sample_<date>_final.csv`, `17_lockfile_sample_<date>_summary.txt` |

## Data sources

Raw data is not included in this repository. The project uses three public sources:

- npm registry (`registry.npmjs.org`) for package version history and declared constraints
- OSV / GitHub Advisory Database (`api.osv.dev`) for vulnerability records and fix versions
- deps.dev BigQuery public dataset for downstream package lists and transitive dependency structure

**BigQuery note:** scripts `03`, `03c`, `03d`, and `09c` require Google Cloud BigQuery access.

**Large-file note:** the 1.2 GB staging file `data/processed/03d_staging.csv` is intentionally
excluded from the repository and can be regenerated from script `03d`.

## Dependencies

Python 3.10+ is recommended. Install the project dependencies with:

```bash
pip install -r requirements.txt
```

Main packages:

- `pandas`
- `numpy`
- `lifelines`
- `matplotlib`
- `requests`
- `google-cloud-bigquery`

## Citation

If you use this repository, please cite the thesis and link to this code repository.
Basic citation metadata is provided in `CITATION.cff`.
