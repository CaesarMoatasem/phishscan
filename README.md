# PhishScan — Phishing URL Detector

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

A small Flask web app that checks whether a URL looks like phishing,
using a machine learning model trained on lexical (string-based)
URL features.

## How it works

All source code lives in the `phishscan` package under `src/`.

1. `feature_extraction.py` — pulls ~20 features straight out of the
   URL string itself (length, entropy, digit ratio, path depth, IP
   address usage, "@" symbol, hyphens, subdomain count, HTTPS usage,
   known shorteners, sensitive keywords, suspicious TLDs, etc.). None
   of these need a network call, so predictions are instant. Scheme
   (`http://`/`https://`) and a leading `www.` are normalized out of
   the length/entropy-based features, so the verdict doesn't depend
   on how someone happens to type the URL.
2. `download_dataset.py` — fetches the two public datasets used for
   training (see below) into `data/`.
3. `train_model.py` — builds the training set from those datasets
   plus a small hand-curated list, trains a RandomForest, and saves
   it as `models/model.pkl`. Prints hold-out accuracy, a classification
   report, a confusion matrix, 3-fold cross-validation, and feature
   importances.
4. `compare_models.py` — benchmarks RandomForest vs. XGBoost, LightGBM
   and SVM on the same split (see [docs/MODEL_COMPARISON.md](docs/MODEL_COMPARISON.md)).
5. `app.py` — Flask app: paste a URL, it extracts features, loads
   the model, and shows a verdict with a confidence score and the
   specific red flags that were detected.
6. `config.py` — every filesystem path (data, models, reports) in one place.

## Dataset

Training data comes from three sources, combined in `train_model.py`:

- **`data/raw_urls.csv`** (~410k rows) — a public benign/malicious
  URL dataset ([faizann24/Using-machine-learning-to-detect-malicious-URLs](https://github.com/faizann24/Using-machine-learning-to-detect-malicious-URLs)),
  labeled `good`/`bad`. This is a general web crawl, so `good` URLs
  skew toward deep content pages rather than bare homepages.
- **`data/top_domains.csv`** (~52k rows) — the top-ranked domains
  from the [Majestic Million](https://majestic.com/reports/majestic-million),
  added as legitimate examples. This fixes a real gap: bare, everyday
  domains like `google.com` are underrepresented in a crawl dataset,
  so without this the model had too few examples of what a real
  top-tier site's homepage actually looks like.
- **`CURATED_URLS`** in `train_model.py` — a small hand-picked,
  scheme-ful list (~100 URLs) kept from the original starter set, so
  the model still sees a few genuine http-vs-https examples.

The datasets and the trained model are **not** committed to git (they're
large and reproducible) — see `.gitignore`.

## Quick install (Windows, one command)

From the project folder in PowerShell:

```powershell
.\install.ps1
```

This installs PhishScan into its own folder, **`%USERPROFILE%\PhishScan`**
(for example `C:\Users\you\PhishScan`), so it keeps working even if you
delete the downloaded copy:

```
PhishScan\
├── src\phishscan\     program code
├── .venv\             Python + libraries
├── data\              training datasets
├── models\            trained model
├── reports\figures\   charts (ROC curves, ...)
├── reports\logs\      a report of every training / comparison run
├── reports\pdf\       a PDF report of every URL scan
├── reports\json\      the same scan reports as JSON
└── LICENSE, NOTICE, README.md
```

It downloads the datasets, trains the model (a few minutes, first time
only) and adds a **`phishscan`** command to PowerShell. Then, from any
folder, in any new PowerShell window:

```powershell
phishscan                                   # start the website and open the browser
phishscan https://www.google.com            # check a URL in the terminal
phishscan https://www.google.com --no-ai    # ...without the AI analysis
phishscan reports                           # open the reports folder
phishscan train                             # retrain the model
phishscan help                              # all commands
```

### Scan reports (PDF + JSON) with a live AI analysis

Every URL check in the terminal saves a report twice, with the same name:

```
reports\pdf\scan_2026-12-15_143012.pdf     to read or share
reports\json\scan_2026-12-15_143012.json   the same data, for other programs
```

The report holds the scan date and time, the verdict and confidence for
each URL, its red flags, the 21 measured features, and an **AI analysis
written by Claude** (`claude-opus-5-5`) at scan time. You see Claude's text
appear live in the terminal while it writes. On the website, after a scan,
press **Generate PDF report**: the analysis streams onto the page, then
**Download PDF** / **Download JSON** appear.

The AI analysis needs Claude access. Sign in once with the `ant` CLI:

```powershell
ant auth login      # or set the ANTHROPIC_API_KEY environment variable
```

Without it the scan and the report still work; the report just says why
there is no AI section. **Privacy:** with the AI analysis on, the scanned
URLs and their results are sent to Anthropic's API. Use `--no-ai` (or
untick *AI analysis* on the website) to keep a scan on your computer;
`--no-report` skips saving the files.

Options: `-InstallDir D:\Tools\PhishScan` (install somewhere else),
`-SkipTraining` (train later with `phishscan train`).
Running the installer again updates the program and keeps your data,
model and reports.

### Uninstall

```powershell
phishscan uninstall
```

This removes the `phishscan` command and deletes the PhishScan folder
(program, data, trained model and reports). It asks before deleting.
You can also run `uninstall.ps1` inside the PhishScan folder. A folder
that contains `.git` (your cloned project) is never deleted.

> **Troubleshooting**
> - *"running scripts is disabled"*: run
>   `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` once.
> - *"self-signed certificate in certificate chain"*: antivirus HTTPS
>   scanning or a university/company network. The installer already uses
>   the Windows certificate store; if it still fails, install on another
>   network.
> - *"An Application Control policy has blocked this file"*: Windows
>   **Smart App Control** is blocking compiled library files (pandas,
>   scikit-learn). Use WSL, another PC, or turn Smart App Control off.

## Manual setup (any OS)

```bash
python -m venv .venv
.venv\Scripts\activate             # Windows  (Linux/macOS: source .venv/bin/activate)
pip install -e ".[dev]"            # installs the package + dependencies + pytest

python -m phishscan.download_dataset   # fetches data/*.csv (~25MB)
python -m phishscan.train_model        # trains models/model.pkl
python -m phishscan.app                # starts the server
```

Then open **http://127.0.0.1:5000** in your browser.

If `data/raw_urls.csv` / `data/top_domains.csv` are missing,
`train_model` falls back to `CURATED_URLS` only (small, but keeps
the pipeline runnable without a download).

Run the tests with:

```bash
pytest
```

Current results (your numbers may vary slightly run-to-run):
hold-out accuracy ~92%, 3-fold cross-validation ~92% (± 0.1%).

## Project structure

```
phishing_url_detector/
├── src/
│   └── phishscan/        # all source code (Python package)
│       ├── __init__.py
│       ├── config.py             # central paths (data/, models/, reports/)
│       ├── cli.py                # the `phishscan` command
│       ├── predict.py            # loads the model, classifies a URL
│       ├── report_log.py         # saves run output to reports/logs/
│       ├── report.py             # scan reports: reports/pdf/ + reports/json/
│       ├── ai_analysis.py        # Claude's live analysis for the reports
│       ├── app.py                # Flask app
│       ├── feature_extraction.py # live lexical feature extractor
│       ├── download_dataset.py   # fetches the training datasets into data/
│       ├── train_model.py        # builds the dataset, trains, saves the model
│       ├── compare_models.py     # model benchmark (RF / XGB / LGBM / SVM)
│       ├── templates/index.html
│       └── static/style.css
├── tests/                        # pytest unit tests
├── data/                         # downloaded datasets (git-ignored)
├── models/                       # trained model.pkl (git-ignored)
├── reports/
│   ├── figures/                  # confusion matrices, feature importance, ROC
│   ├── logs/                     # saved experiment output
│   ├── pdf/                      # scan reports as PDF (git-ignored)
│   └── json/                     # scan reports as JSON (git-ignored)
├── docs/
│   ├── MODEL_COMPARISON.md
│   └── diagrams/                 # UML class / communication / classification diagrams
├── install.ps1                   # one-command Windows installer
├── uninstall.ps1                 # removes PhishScan (same as `phishscan uninstall`)
├── pyproject.toml
├── requirements.txt
├── LICENSE                       # Apache License 2.0
├── NOTICE
└── README.md
```

## License

Copyright 2026 Moatasem Morsy.

Licensed under the [Apache License, Version 2.0](LICENSE). See [NOTICE](NOTICE)
for third-party data attributions.
