# PhishScan — Phishing URL Detector

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

A small Flask web app and command-line tool that checks whether a URL
is phishing: a machine learning model trained on lexical (string-based)
URL features, followed by step-by-step checks of the real domain, which
a local AI (Ollama) or Claude explains in plain words.

## Step-by-step checks

After the model's verdict, every URL goes through these checks. None of
them opens the page itself:

| # | Check | What it finds |
|---|---|---|
| 1 | HTTP or HTTPS | HTTP isn't encrypted (anyone on the network can read a typed password); HTTPS is, but a padlock doesn't prove the site is honest |
| 2 | Famous site or lookalike | a top site, or an imitation of one: `ydoutube.com`, `amaz0n.com`, `youtube.xyz`, `paypal-login.example.com` |
| 3 | Known phishing lists | [OpenPhish](https://openphish.com) and [Phishing.Database](https://github.com/Phishing-Database/Phishing.Database), downloaded and cached in `data/blocklists/` |
| 4 | Domain exists (DNS) | whether the name leads to a server, and its IP address |
| 5 | IP owner | which network runs that IP (RDAP) |
| 6 | Domain age | when the domain was registered (RDAP); brand-new domains are a classic phishing sign |
| 7 | HTTPS certificate | whether the server's certificate is valid for that name |

A URL on a phishing list, or imitating a famous site, is reported as
**Phishing** even when the model said Legitimate (the model's own answer
is kept in the report). Checks 3-7 go online: the domain is looked up in
DNS and on rdap.org, and the server is asked for its certificate. Use
`--offline` to skip them.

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

(On Linux or macOS? See [Quick install (Linux and macOS)](#quick-install-linux-and-macos-one-command).)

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
phishscan https://www.google.com --offline  # ...without the online checks
phishscan models                            # AI models you can choose
phishscan reports                           # open the reports folder
phishscan train                             # retrain the model
phishscan help                              # all commands
```

Options: `-InstallDir D:\Tools\PhishScan` (install somewhere else),
`-SkipTraining` (train later with `phishscan train`).
Running the installer again updates the program and keeps your data,
model and reports.

### Scan reports (PDF + JSON) with a live AI analysis

Every URL check in the terminal saves a report twice, with the same name:

```
reports\pdf\scan_2026-12-15_143012.pdf     to read or share
reports\json\scan_2026-12-15_143012.json   the same data, for other programs
```

The report holds the scan date and time, the verdict and confidence for
each URL, its red flags, the 21 measured features, and an **AI analysis**:
an LLM reads the scan output and explains it in plain words (risk level,
what the red flags mean, what to do, and whether the verdict looks
doubtful). You see the text appear live while the model writes it. On
the website, after a scan, pick the AI in the dropdown and press
**Generate PDF report**: the analysis streams onto the page, then
**Download PDF** / **Download JSON** appear.

#### Choosing the AI and the model

| AI | Runs | Setup |
|---|---|---|
| **Ollama** (default) | on your computer, free, nothing leaves your PC | install [Ollama](https://ollama.com), then e.g. `ollama pull gemma3` |
| **Claude** | Anthropic's API (`claude-opus-5-5`) | `ant auth login` (or set `ANTHROPIC_API_KEY`) |

```powershell
phishscan models                                     # list the models you can use
phishscan https://example.com --model gemma4:12b     # pick an Ollama model
phishscan https://example.com --ai claude            # use Claude instead
phishscan https://example.com --no-ai                # no AI analysis
phishscan --model gemma4:12b                         # website, model preselected
```

To change the defaults for good, set these once (then open a new
PowerShell window):

```powershell
[Environment]::SetEnvironmentVariable("PHISHSCAN_OLLAMA_MODEL", "gemma4:12b", "User")
[Environment]::SetEnvironmentVariable("PHISHSCAN_AI", "claude", "User")   # or "ollama"
```

Without a chosen model PhishScan uses the first model installed in
Ollama. Big models give better explanations but are slower: the first
report after starting Ollama can take a few minutes while the model
loads. If the AI isn't available the scan and the report still work;
the report says why there is no AI section. **Privacy:** with Ollama
everything stays on your computer; with Claude the scanned URLs and their
results are sent to Anthropic. `--no-report` skips saving the files.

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

## Quick install (Linux and macOS, one command)

Needs Python 3.9 or newer; 3.11+ is best (on Ubuntu/Debian also
`sudo apt install python3-venv`; on macOS `brew install python`, because
the Mac's built-in Python is too old for the current libraries).
From the project folder, in Terminal:

```bash
./install.sh
```

It works like the Windows installer: PhishScan goes into its own folder,
**`~/PhishScan`**, with the same layout (`src/`, `.venv/`, `data/`,
`models/`, `reports/pdf/`, `reports/json/`, ...). It downloads the
datasets, trains the model, and adds a **`phishscan`** command (a small
launcher in `~/.local/bin`, added to your PATH if needed). Open a new
terminal, then every command above works the same way:

```bash
phishscan                          # start the website
phishscan https://www.google.com   # check a URL, live AI analysis, PDF + JSON report
phishscan models                   # AI models you can choose
phishscan uninstall                # remove it again (asks first)
```

Options: `--dir /path` (install somewhere else), `--skip-training`
(train later with `phishscan train`), `--command NAME` (another command
name), `--no-command`. Running `./install.sh` again updates the program
and keeps your data, model and reports. `uninstall.sh` in the PhishScan
folder does the same as `phishscan uninstall`; add `--yes` to skip the
question. A folder that contains `.git` (your cloned project) is never
deleted.

For the AI analysis, install Ollama from
[ollama.com/download](https://ollama.com/download) (on macOS also
`brew install ollama`), then for example `ollama pull gemma3`.

On macOS, `phishscan compare` (the XGBoost / LightGBM benchmark) also
needs `brew install libomp`; scanning and training don't.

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
│       ├── investigate.py        # step-by-step checks (DNS, RDAP, certificate, lists)
│       ├── lookalike.py          # catches imitations of famous domains
│       ├── report_log.py         # saves run output to reports/logs/
│       ├── report.py             # scan reports: reports/pdf/ + reports/json/
│       ├── ai_analysis.py        # live AI analysis (Ollama or Claude)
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
├── install.sh                    # one-command Linux installer
├── uninstall.sh                  # removes PhishScan on Linux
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
