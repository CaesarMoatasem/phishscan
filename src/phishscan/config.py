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
MODEL_PATH = MODELS_DIR / "model.pkl"
ROC_CURVES_PATH = FIGURES_DIR / "roc_curves.png"
