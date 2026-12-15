# Copyright 2026 Moatasem Morsy
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""
config.py

Central place for every filesystem path the project uses, so no module
has to guess where data/, models/ or reports/ live.

All paths resolve relative to the project root (two levels above this
file: src/phishscan/config.py -> project root). Override the
root with the PHISHSCAN_HOME environment variable if needed.
"""

import os
from pathlib import Path

PROJECT_ROOT = Path(
    os.environ.get("PHISHSCAN_HOME", Path(__file__).resolve().parents[2])
)

DATA_DIR = PROJECT_ROOT / "data"
MODELS_DIR = PROJECT_ROOT / "models"
REPORTS_DIR = PROJECT_ROOT / "reports"
FIGURES_DIR = REPORTS_DIR / "figures"
LOGS_DIR = REPORTS_DIR / "logs"
PDF_DIR = REPORTS_DIR / "pdf"      # one PDF report per scan
JSON_DIR = REPORTS_DIR / "json"    # the same report as JSON

RAW_URLS_PATH = DATA_DIR / "raw_urls.csv"
TOP_DOMAINS_PATH = DATA_DIR / "top_domains.csv"
PHIUSIIL_PATH = DATA_DIR / "phiusiil_urls.csv"          # 2024 labeled URLs (UCI)
PHISHING_LINKS_PATH = DATA_DIR / "phishing_links.csv"   # current phishing URLs
TRANCO_PATH = DATA_DIR / "tranco_top.csv"               # current top sites
PUBLIC_SUFFIX_PATH = DATA_DIR / "public_suffix_list.dat"  # publicsuffix.org
# Domains where anyone can get a subdomain (duckdns.org, pages.dev, ...),
# built by `phishscan download` / `phishscan train`.
SHARED_HOSTING_PATH = DATA_DIR / "shared_hosting.txt"
# Real pages (https + path) of popular sites, from their sitemaps. Ships with
# the code; rebuilt with scripts/build_legit_urls.py.
LEGIT_URLS_PATH = Path(__file__).resolve().parent / "datasets" / "legit_urls.csv"
MODEL_PATH = MODELS_DIR / "model.pkl"
MODEL_INFO_PATH = MODELS_DIR / "model.json"   # how and with what the model was trained
ROC_CURVES_PATH = FIGURES_DIR / "roc_curves.png"
