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
download_dataset.py

Fetches the two public training datasets into data/:

1. data/raw_urls.csv - ~420k URLs labeled "good"/"bad" from
   https://github.com/faizann24/Using-machine-learning-to-detect-malicious-URLs

2. data/top_domains.csv - the top ~52k domains from the Majestic Million
   (https://majestic.com/reports/majestic-million)

Run with:  python -m phishing_detector.download_dataset
"""

import os
import urllib.request

from phishing_detector.config import DATA_DIR, RAW_URLS_PATH, TOP_DOMAINS_PATH

RAW_URLS_URL = (    
    "https://raw.githubusercontent.com/faizann24/"
    "Using-machine-learning-to-detect-malicious-URLs/master/data/data.csv"
)
MAJESTIC_URL = "https://downloads.majestic.com/majestic_million.csv"
# The full Majestic Million is ~80MB; we only need the top (most popular,
# most trustworthy) rows, so fetch a byte-range instead of the whole file.
MAJESTIC_RANGE_BYTES = 4_000_000


def download_raw_urls():
    print(f"Downloading {RAW_URLS_URL} ...")
    urllib.request.urlretrieve(RAW_URLS_URL, RAW_URLS_PATH)
    size_mb = os.path.getsize(RAW_URLS_PATH) / (1024 * 1024)
    print(f"Saved to {RAW_URLS_PATH} ({size_mb:.1f} MB)")


def download_top_domains():
    print(f"Downloading top domains from {MAJESTIC_URL} "
          f"(first {MAJESTIC_RANGE_BYTES:,} bytes) ...")
    req = urllib.request.Request(
        MAJESTIC_URL, headers={"Range": f"bytes=0-{MAJESTIC_RANGE_BYTES}"}
    )
    with urllib.request.urlopen(req) as resp:
        raw = resp.read().decode("utf-8", errors="ignore")
    # The byte range can cut off mid-row; drop the last (possibly partial) line.
    lines = raw.splitlines()[:-1]
    with open(TOP_DOMAINS_PATH, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    print(f"Saved {len(lines) - 1} domains to {TOP_DOMAINS_PATH}")


def main():
    os.makedirs(DATA_DIR, exist_ok=True)
    download_raw_urls()
    download_top_domains()


if __name__ == "__main__":
    main()
