# PhishScan — Phishing URL Detector

[![Tests](https://github.com/CaesarMoatasem/phishscan/actions/workflows/tests.yml/badge.svg)](https://github.com/CaesarMoatasem/phishscan/actions/workflows/tests.yml)
[![Release](https://img.shields.io/github/v/release/CaesarMoatasem/phishscan)](https://github.com/CaesarMoatasem/phishscan/releases)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
![Platforms](https://img.shields.io/badge/platforms-Windows%20%7C%20Linux%20%7C%20macOS-lightgrey)

PhishScan checks whether a link is a phishing site, and explains why.
It works in three layers:

1. **A machine-learning model** reads the URL's text (length, characters,
   domain shape, keywords...) and gives a first verdict in milliseconds.
2. **Seven step-by-step checks** look at the real domain: HTTP or HTTPS,
   lookalikes of famous sites, phishing lists (including Google Safe
   Browsing), DNS, who owns the server, how old the domain is, and its
   HTTPS certificate. The page itself is never opened.
3. **An AI** (a local model with [Ollama](https://ollama.com), or Claude)
   walks through every check in plain words and ends with a verdict,
   the reasons, and what to do.

Use it from a terminal or a local website, on Windows, Linux and macOS.
Every scan can be saved as a PDF and JSON report.

```
$ phishscan https://www.ydoutube.com --no-ai

  URL:        https://www.ydoutube.com
  Verdict:    PHISHING  (Imitates a famous site)
              decided by the checks: imitates a famous website (the model alone said Legitimate, 95.5%)
  Checks:
    1. ✓  HTTP or HTTPS
    2. ✗  Famous site or lookalike
         Looks like youtube.com with a letter changed (ydoutube.com) - a
         common fake-site trick.
    3. ✓  Known phishing lists
    4. ✗  Domain exists (DNS)
         www.ydoutube.com does not exist (no DNS record). The link is
         broken or made up, or the site was already taken down.
    5. –  Who runs the server (IP owner)
    6. ✗  Domain age
         ydoutube.com is not registered at all - nobody owns this name.
    7. –  HTTPS certificate
```

(✓ fine, ✗ a problem, ! a warning, – skipped. Some explanations are
shortened here.)

## Quick start

```bash
git clone https://github.com/CaesarMoatasem/phishscan.git
cd phishscan
./install.sh                 # Windows (PowerShell): .\install.ps1
```

Open a new terminal, then:

```bash
phishscan doctor                         # check that everything works
phishscan https://github.com/login       # check a link
phishscan                                # or use the website
```

You can delete the `phishscan` folder you cloned afterwards: PhishScan
runs from its own folder. Details for each system are under [Install](#install).

## Contents

- [Quick start](#quick-start)
- [Install](#install)
- [Using PhishScan](#using-phishscan)
- [Settings and API keys](#settings-and-api-keys)
- [How it decides](#how-it-decides)
- [The model](#the-model)
- [Privacy](#privacy)
- [Troubleshooting](#troubleshooting)
- [For developers](#for-developers)
- [License](#license)

## Install

PhishScan installs into its own folder and adds a `phishscan` command.
The installer creates a Python environment, downloads the training data
(about 120 MB), and trains the model (about 2 minutes, roughly 1.5 GB of
memory). Running the installer again updates PhishScan and keeps your
data, model, reports and settings. After installing, you can delete the
folder you cloned: PhishScan runs from its own folder.

### Windows

Needs [Python 3.11+](https://www.python.org/downloads/) and
[Git](https://git-scm.com). In PowerShell:

```powershell
git clone https://github.com/CaesarMoatasem/phishscan.git
cd phishscan
.\install.ps1
```

Then open a **new** PowerShell window. Options: `-InstallDir D:\Tools\PhishScan`,
`-SkipTraining` (train later with `phishscan train`).

### Linux and macOS

Needs Python 3.11+ (Ubuntu/Debian: `sudo apt install python3 python3-venv`;
macOS: `brew install python`, because the Mac's built-in Python is too
old). In a terminal:

```bash
git clone https://github.com/CaesarMoatasem/phishscan.git
cd phishscan
./install.sh
```

The installer first checks your computer (system, Python, disk space, an
older install, Ollama), then works through 8 numbered steps. Long output
goes to `~/.phishscan/install.log`, so the screen stays readable:

```
Checking your computer
  ✓ macOS 15.2 (arm64)
  ✓ Python 3.13.1 (/opt/homebrew/bin/python3.13)
  ✓ Disk space: 212 GB free
  ✓ Installing into /Users/you/.phishscan
    Ollama: not installed (optional, for the AI explanations - offered at the end)

[1/8] Program files
  ✓ copied the program to /Users/you/.phishscan
[2/8] Python environment
  ✓ creating /Users/you/.phishscan/.venv (3s)
[3/8] Libraries (first time: a few minutes)
  ✓ installing PhishScan and its libraries (46s)
...
[8/8] AI explanations (optional): Ollama
  Install Ollama now? [Y/n]
```

**Ollama** (for the AI explanations) is optional. If it's missing, the
installer offers to install it: on macOS with Homebrew, on Linux with
Ollama's official installer, which may ask for your password. If Ollama
has no model yet, it offers to download `gemma3` (about 3 GB) and makes
it the default. Without a keyboard (scripts, CI) it never installs
anything you didn't ask for.

Then open a **new** terminal and run `phishscan doctor` to check
everything. Options:

| Option | What it does |
|---|---|
| `--with-ollama` | install Ollama and a model without asking |
| `--no-ollama` | don't check for or offer Ollama |
| `--ollama-model NAME` | the model to download (default `gemma3`) |
| `--skip-training` | skip the download and training (later: `phishscan train`) |
| `--dir PATH` | install somewhere else |
| `--command NAME` / `--no-command` | another command name / no command |

An install from an older version in `~/PhishScan` is moved to
`~/.phishscan` automatically, with your data, reports and settings.

### What gets installed

```
~/.phishscan/              Linux and macOS (hidden folder)
C:\Users\<you>\PhishScan\  Windows
├── .env                   your settings and API keys
├── install.log            what the last install did (Linux and macOS)
├── src/phishscan/         the program
├── .venv/                 Python and its libraries
├── data/                  training datasets, cached phishing lists
├── models/                model.pkl (~3 MB) and model.json (how it was trained)
└── reports/
    ├── pdf/  json/        one report per scan
    └── logs/              a log of every training run
```

### Uninstall

```bash
phishscan uninstall
```

Works the same on every system. It asks first, then removes the command
and the PhishScan folder, including your reports and `.env`. A folder
containing `.git` (your cloned copy) is never deleted. Ollama and its
models are not touched.

## Using PhishScan

```bash
phishscan                                  # the website, opened in your browser
phishscan https://example.com/login        # check a URL in the terminal
phishscan URL1 URL2 URL3                   # several at once
phishscan https://example.com --no-ai      # without the AI explanation (fast)
phishscan https://example.com --offline    # without the online checks
phishscan https://example.com --no-report  # don't save PDF/JSON
phishscan URL1 URL2 --json > results.json  # results as JSON, for scripts
phishscan doctor                           # check that everything works
phishscan reports                          # open the reports folder
phishscan config                           # settings and API keys
phishscan models                           # which AI models you can use
phishscan --version                        # version and model details
phishscan help                             # everything else
```

Checking several links ends with a summary:

```
  Summary
    ✓ LEGITIMATE  Trusted site              https://github.com/login
    ✗ PHISHING    Imitates a famous site    https://www.ydoutube.com
  2 links checked: 1 phishing, 1 legitimate.
```

`phishscan doctor` checks the model, the data, the internet connection,
your API keys and Ollama, and says how to fix anything that's missing:

```
  ✓  Model: trained 2026-12-15, accuracy 92.0% on unseen websites
  ✓  Lists for the checks: famous sites, public suffixes, shared hosting
  ✓  Internet: reachable (needed for the online checks)
  !  Google Safe Browsing key: not set
       free, makes the phishing-list check stronger - see README ...
  ✓  Ollama: running, 1 model(s), using gemma3
```

The exit code is `0` if all links are legitimate, `1` if any is phishing,
and `2` on an error, so PhishScan can be used in scripts. A mistyped
command gets a suggestion (`phishscan docter` → *did you mean
`phishscan doctor`?*).

**The website** (`phishscan`) runs only on your computer, at
http://127.0.0.1:5000. Paste a link to see the verdict and the checks;
press **Generate PDF report** to get the AI explanation live and download
the report. **Settings** (top right) edits your API keys.

### The AI explanation

| AI | Runs | Setup |
|---|---|---|
| **Ollama** (default) | on your computer, free, nothing leaves it | install [Ollama](https://ollama.com), then e.g. `ollama pull gemma3` |
| **Claude** | Anthropic's API (`claude-opus-5-5`) | `ant auth login`, or `ANTHROPIC_API_KEY` in `.env` |

```bash
phishscan https://example.com --model gemma4:12b   # a specific Ollama model
phishscan https://example.com --ai claude          # Claude instead
```

`phishscan models` lists the Ollama models you have. To make one the
default, run `phishscan config set PHISHSCAN_OLLAMA_MODEL gemma3`. Without
a default, PhishScan uses the first installed model that can write text.
It skips embedding-only models such as `nomic-embed-text`, which Ollama
can't use for an explanation.

The AI reads the results of the checks; it doesn't look anything up
itself, so it can't invent facts about the site. The first answer after
starting Ollama can take a few minutes while the model loads. If the AI
isn't available, the scan and the report still work.

## Settings and API keys

All settings live in **one file, `.env`, in the PhishScan folder**
(`~/.phishscan/.env` on Linux and macOS, `C:\Users\<you>\PhishScan\.env`
on Windows). The installer
creates it with every setting explained. Change it in whichever way you
like:

- **Terminal:** `phishscan config` shows everything (keys masked);
  `phishscan config set NAME VALUE`, `phishscan config unset NAME`,
  `phishscan config edit` (opens a text editor).
- **Website:** the **Settings** page.
- **Any text editor:** one `NAME=value` per line.

| Setting | What it does |
|---|---|
| `GOOGLE_SAFE_BROWSING_API_KEY` | adds Google Safe Browsing to check 3 |
| `ANTHROPIC_API_KEY` | for `--ai claude` (not needed after `ant auth login`) |
| `PHISHSCAN_AI` | default AI: `ollama` or `claude` |
| `PHISHSCAN_OLLAMA_MODEL` | default Ollama model, e.g. `gemma4:12b` |
| `OLLAMA_HOST` | if Ollama doesn't run at 127.0.0.1:11434 |
| `PHISHSCAN_OFFLINE` | `1` = skip the online checks by default |

A real environment variable with the same name wins over the file. The
file is never committed to git and, on Linux/macOS, only you can read it.

### Google Safe Browsing key

Google Safe Browsing is the list Chrome, Firefox and Safari use to warn
about dangerous sites. The key is free for non-commercial use:

1. Open the [Google Cloud console](https://console.cloud.google.com/) and
   create a project (any name).
2. Go to **APIs & Services → Library**, search for **Safe Browsing API**,
   and press **Enable**.
3. Go to **APIs & Services → Credentials → Create credentials → API key**,
   and copy the key. (Recommended: **Restrict key** to the Safe Browsing
   API.)
4. Save it: `phishscan config set GOOGLE_SAFE_BROWSING_API_KEY <your key>`,
   or paste it on the website's Settings page.

Without a key, check 3 uses OpenPhish and Phishing.Database only and
suggests adding one.

## How it decides

```
URL ──► model (text only) ──► 7 checks ──► final verdict ──► AI explanation
                                                          └► PDF + JSON report
```

| # | Check | What it looks at |
|---|---|---|
| 1 | HTTP or HTTPS | HTTP isn't encrypted: anyone on the same Wi-Fi can read a typed password. HTTPS is, but a padlock doesn't prove a site is honest |
| 2 | Famous site or lookalike | one of the most popular sites, or an imitation: `ydoutube.com`, `amaz0n.com`, `rnicrosoft.com`, `youtube.xyz`, `paypal-login.example.com` |
| 3 | Known phishing lists | [OpenPhish](https://openphish.com), [Phishing.Database](https://github.com/Phishing-Database/Phishing.Database), and [Google Safe Browsing](https://safebrowsing.google.com) with a key |
| 4 | Domain exists (DNS) | whether the name leads to a server, and its IP address. An answer like `::1` or `127.0.0.1` means your network or internet provider probably blocks the site (a DNS "sinkhole") |
| 5 | IP owner | which organisation runs that network (RDAP). Skipped when step 4 looks blocked, since the address would be the provider's block page, not the site |
| 6 | Domain age | when the domain was registered, in whole years and months; brand-new domains are a classic sign |
| 7 | HTTPS certificate | whether the server's certificate is valid for that name |

**The final verdict** is the model's, except when the checks know better:

- on a phishing list, or imitating a famous site → **Phishing**, even if
  the model said Legitimate;
- one of the ~1,000 most popular sites (`github.com/login`,
  `en.wikipedia.org/wiki/...`) and on no list → **Legitimate**;
- an **established** site → **Legitimate**: one of the ~52,000 known
  sites, registered at least 2 years ago (or, where the registry publishes
  no dates, one of the top 10,000), with a valid certificate, on no list,
  and no check found anything wrong. This needs the online checks.

Popularity never vouches for pages that anyone can publish:

- **services where anyone can publish** (Google Docs and Sites, GitHub
  Pages, Firebase, Netlify, form builders, file sharing...): a hand-made
  list, plus `data/shared_hosting.txt`, which `phishscan download` builds
  from the private section of the [Public Suffix List](https://publicsuffix.org)
  and from the training data: every domain with 10+ different phishing
  subdomains (`duckdns.org`, `pages.dev`...) or 10+ phishing pages of its
  own (link shorteners, link-in-bio pages);
- **redirect links** that pass you on to another address
  (`google.com/url?q=https://...`) are judged by where they lead.

The model's own answer is always shown next to the final one.

**What the number or label next to the verdict means:**

| Shown | Meaning |
|---|---|
| `87.3% confidence` | the model decided; the number is how sure it is (50% = a coin flip, 100% = certain) |
| `Trusted site` | one of the ~1,000 most popular sites, on no phishing list |
| `Established site` | a known site, years old, valid certificate, on no list |
| `Imitates a famous site` | a lookalike of a popular site |
| `On a phishing list` | listed by OpenPhish, Phishing.Database or Google Safe Browsing |

The labels replace a percentage because the checks give evidence, not a
probability.

## The model

A `HistGradientBoostingClassifier` (scikit-learn) on 21 lexical features
of the URL. It is about 3 MB and trains in about two minutes.

**Training data** (917,128 URLs), downloaded by `phishscan download`:

| Source | URLs | Label |
|---|---|---|
| [faizann24 malicious-URL dataset](https://github.com/faizann24/Using-machine-learning-to-detect-malicious-URLs) (older) | ~410k | both |
| [PhiUSIIL](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset) (UCI, 2024) | ~230k | both |
| [Phishing.Database](https://github.com/Phishing-Database/Phishing.Database) active phishing links | 150k | phishing |
| [Tranco](https://tranco-list.eu) top 100k sites, as homepages | 100k | legitimate |
| Real pages of popular sites, from their sitemaps (`src/phishscan/datasets/legit_urls.csv`) | 26,871 | legitimate |

The last source matters: the public datasets' legitimate URLs are mostly
bare homepages while their phishing URLs have paths, so a model trained on
them alone learns "a URL with a path is phishing". The real pages, which
count five times in training, fix most of that.

**The model alone**, on 207,426 URLs from websites it never saw (the test
set is split by domain, so no site appears in both training and testing):

| | Old model (v0.1) | Since v1.0 |
|---|---|---|
| Accuracy | 85.8% | **92.0%** |
| Currently active phishing caught | 68% | **88.7%** |
| All phishing caught (recall) | — | 89.0% |
| Legitimate URLs kept (recall) | — | 93.4% |
| Real pages (https + path) kept | — | 90.3% |
| Model file | 369 MB | **2.9 MB** |

**The whole system** (model + the 7 checks, online), on 300 random URLs per
group from those unseen websites. The phishing-list check was switched off
for this test, as the phishing URLs come from one of those lists: this is
the hardest case, phishing that no list knows yet.

| Group | Model alone | Model + checks |
|---|---|---|
| Currently active phishing (Phishing.Database) | 91.3% | 91.3% |
| Phishing from PhiUSIIL (2024) | 97.0% | 97.0% |
| Real pages of popular sites | 95.0% | 95.7% |
| Homepages of top sites | 97.0% | 97.0% |

No phishing URL was turned into "Legitimate" by the checks. With the
lists on, any URL they contain is caught as well.

`models/model.json` records the scikit-learn version the model was made
with; if it doesn't match, PhishScan asks you to run `phishscan train`
instead of crashing. Every training run prints a sanity check on real
pages and fakes and is logged to `reports/logs/`.

[docs/MODEL_COMPARISON.md](docs/MODEL_COMPARISON.md) compares
RandomForest, XGBoost, LightGBM and SVM.

## Privacy

- The page itself is never opened or downloaded.
- The online checks send the **domain name** to your DNS resolver and
  to rdap.org, and ask the site's server for its certificate. With a key,
  the **URL** is sent to Google Safe Browsing. `--offline` (or
  `PHISHSCAN_OFFLINE=1`) skips all of this.
- The AI: with Ollama nothing leaves your computer; with Claude the URLs
  and check results are sent to Anthropic.
- The website listens only on 127.0.0.1, refuses requests for other host
  names and posts from other websites, and its Settings form needs a
  secret token.

## Troubleshooting

Start with `phishscan doctor`: it finds most problems and says how to fix
them.

- **`phishscan: command not found`** right after installing: open a new
  terminal window, so it reads the updated PATH. The command is in
  `~/.local/bin` (Linux and macOS).
- **The installer stopped with an error** (Linux and macOS): the last lines
  of `~/.phishscan/install.log` are shown; the full log has every detail.
  Fix the cause and run `./install.sh` again: it continues where it can.
- **"running scripts is disabled"** (Windows): run
  `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` once.
- **"Windows Smart App Control blocked one of its library files"**: right
  after a restart Windows may not have checked the file online yet; wait a
  minute and run the command again.
- **AI analysis errors** now include what Ollama or Claude said was
  wrong, for example `HTTP 400 Bad Request: "nomic-embed-text" does not
  support chat`. That one means the model can't write text: pick another
  with `phishscan models` and `phishscan config set
  PHISHSCAN_OLLAMA_MODEL NAME`. (Before 1.1.1 the message was only
  "HTTP Error 400: Bad Request".)
- **Step 4 says the site "points to a private/local address"**: a real
  website never does. Your network or internet provider most likely blocks
  the site through DNS, so its real server can't be seen from your
  connection, and steps 5 and 7 are skipped. Treat the link as dangerous.
- **"AI analysis failed: HTTP Error 500"**: Ollama couldn't load the model
  (often right after a restart, or not enough graphics memory). Run the
  command again, or try a smaller model.
- **"The trained model can't be loaded"**: the model was made with another
  scikit-learn version. Run `phishscan train`.
- **"self-signed certificate in certificate chain"** during install:
  antivirus HTTPS scanning or a company network; install on another
  network.

## For developers

```bash
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
python -m pytest                   # the tests
phishscan download && phishscan train
```

GitHub Actions runs the tests on Windows and Linux (Python 3.11 and 3.13)
and macOS (Python 3.13), tests both installers, and does a full download-train-scan run
on Linux for every push. Pushing a `v*` tag publishes a GitHub release
with the notes from [CHANGELOG.md](CHANGELOG.md).

`scripts/build_legit_urls.py` rebuilds the real-pages dataset.

```
src/phishscan/
├── cli.py                 the phishscan command
├── doctor.py              phishscan doctor
├── app.py                 the local website (Flask)
├── predict.py             loads the model, combines model + checks
├── feature_extraction.py  the 21 URL features
├── investigate.py         the 7 step-by-step checks
├── lookalike.py           famous sites, lookalikes, trusted sites
├── ai_analysis.py         AI explanation (Ollama or Claude)
├── report.py              PDF + JSON reports
├── settings.py            the .env file
├── download_dataset.py    downloads the training data
├── train_model.py         builds the dataset, trains, evaluates
├── compare_models.py      model benchmark
└── datasets/legit_urls.csv
```

## License

Copyright 2026 Moatasem Morsy. Licensed under the
[Apache License, Version 2.0](LICENSE). See [NOTICE](NOTICE) for the
datasets and services PhishScan uses and their licenses.
