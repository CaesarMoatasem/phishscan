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

Fetches the public training datasets into data/:

1. data/raw_urls.csv - ~420k URLs labeled "good"/"bad" from
   https://github.com/faizann24/Using-machine-learning-to-detect-malicious-URLs
   (older, 2010s URLs without a scheme).

2. data/top_domains.csv - the top ~52k domains from the Majestic Million
   (https://majestic.com/reports/majestic-million). Also used by the
   famous-site / lookalike check.

3. data/phiusiil_urls.csv - the PhiUSIIL Phishing URL Dataset (2024,
   ~235k URLs, CC BY 4.0) from the UCI Machine Learning Repository:
   https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset

4. data/phishing_links.csv - 150k phishing URLs sampled from the
   Phishing.Database list of currently active phishing links
   (https://github.com/Phishing-Database/Phishing.Database, MIT).

5. data/tranco_top.csv - the top 100k sites of the Tranco ranking
   (https://tranco-list.eu), as current legitimate homepages.

6. data/public_suffix_list.dat - the Public Suffix List
   (https://publicsuffix.org, MPL 2.0). Its "private" section lists the
   services where anyone can get a subdomain (duckdns.org, github.io...).
   Together with the domains that host many different phishing
   subdomains in sources 3-4, it becomes data/shared_hosting.txt: pages
   under those domains are never vouched for by the domain's popularity.

Run with:  python -m phishscan.download_dataset
"""

import collections
import csv
import io
import os
import random
import tempfile
import urllib.request
import zipfile

from phishscan.config import (DATA_DIR, PHISHING_LINKS_PATH, PHIUSIIL_PATH, PUBLIC_SUFFIX_PATH,
                              RAW_URLS_PATH, SHARED_HOSTING_PATH, TOP_DOMAINS_PATH,
                              TRANCO_PATH)

RAW_URLS_URL = (    
    "https://raw.githubusercontent.com/faizann24/"
    "Using-machine-learning-to-detect-malicious-URLs/master/data/data.csv"
)
MAJESTIC_URL = "https://downloads.majestic.com/majestic_million.csv"
# The full Majestic Million is ~80MB; we only need the top (most popular,
# most trustworthy) rows, so fetch a byte-range instead of the whole file.
MAJESTIC_RANGE_BYTES = 4_000_000
PHIUSIIL_URL = "https://archive.ics.uci.edu/static/public/967/phiusiil+phishing+url+dataset.zip"
PHISHING_LINKS_URL = ("https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/"
                      "master/phishing-links-ACTIVE.txt")
PHISHING_LINKS_SAMPLE = 150_000
TRANCO_URL = "https://tranco-list.eu/top-1m.csv.zip"
TRANCO_TOP = 100_000
PUBLIC_SUFFIX_URL = "https://publicsuffix.org/list/public_suffix_list.dat"
# A domain with at least this many different phishing subdomains in the
# data is treated as a shared hosting service.
SHARED_MIN_PHISHING_HOSTS = 10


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


def _fetch_to_temp(url: str) -> str:
    """Download url into a temporary file and return its path."""
    print(f"Downloading {url} ...")
    fd, path = tempfile.mkstemp(prefix="phishscan_")
    os.close(fd)
    urllib.request.urlretrieve(url, path)
    return path


def download_phiusiil():
    path = _fetch_to_temp(PHIUSIIL_URL)
    try:
        with zipfile.ZipFile(path) as zf:
            name = next(n for n in zf.namelist() if n.endswith(".csv"))
            with zf.open(name) as raw, open(PHIUSIIL_PATH, "w", newline="", encoding="utf-8") as out:
                reader = csv.DictReader(io.TextIOWrapper(raw, encoding="utf-8-sig"))
                writer = csv.writer(out)
                writer.writerow(["url", "label"])   # label: 1 = legitimate, 0 = phishing
                rows = 0
                for row in reader:
                    writer.writerow([row["URL"], row["label"]])
                    rows += 1
    finally:
        os.remove(path)
    print(f"Saved {rows:,} URLs to {PHIUSIIL_PATH}")


def download_phishing_links():
    path = _fetch_to_temp(PHISHING_LINKS_URL)
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            links = [ln.strip() for ln in f if ln.startswith(("http://", "https://"))]
    finally:
        os.remove(path)
    sample = random.Random(42).sample(links, min(PHISHING_LINKS_SAMPLE, len(links)))
    with open(PHISHING_LINKS_PATH, "w", newline="", encoding="utf-8") as out:
        writer = csv.writer(out)
        writer.writerow(["url"])
        writer.writerows([u] for u in sample)
    print(f"Saved {len(sample):,} of {len(links):,} active phishing URLs to {PHISHING_LINKS_PATH}")


def download_tranco():
    path = _fetch_to_temp(TRANCO_URL)
    try:
        with zipfile.ZipFile(path) as zf, zf.open(zf.namelist()[0]) as raw, \
                open(TRANCO_PATH, "w", newline="", encoding="utf-8") as out:
            writer = csv.writer(out)
            writer.writerow(["rank", "domain"])
            for i, row in enumerate(csv.reader(io.TextIOWrapper(raw, encoding="utf-8"))):
                if i >= TRANCO_TOP:
                    break
                writer.writerow(row)
    finally:
        os.remove(path)
    print(f"Saved the top {TRANCO_TOP:,} Tranco sites to {TRANCO_PATH}")


def download_public_suffixes():
    print(f"Downloading {PUBLIC_SUFFIX_URL} ...")
    req = urllib.request.Request(PUBLIC_SUFFIX_URL, headers={"User-Agent": "PhishScan"})
    with urllib.request.urlopen(req, timeout=60) as resp:
        data = resp.read()
    PUBLIC_SUFFIX_PATH.write_bytes(data)
    print(f"Saved the Public Suffix List to {PUBLIC_SUFFIX_PATH}")


def _private_suffixes() -> set:
    """Suffixes from the private section of the Public Suffix List."""
    if not PUBLIC_SUFFIX_PATH.exists():
        return set()
    out, private = set(), False
    for line in PUBLIC_SUFFIX_PATH.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if "===BEGIN PRIVATE DOMAINS===" in line:
            private = True
        elif private and line and not line.startswith("//"):
            out.add(line.lstrip("*.!").lower())
    return out


def build_shared_hosting() -> int:
    """Write data/shared_hosting.txt and return how many domains it holds."""
    from phishscan.lookalike import _host, _load, redirect_target, split_domain
    shared = _private_suffixes()
    hosts = collections.defaultdict(set)      # domain -> phishing subdomains
    pages = collections.defaultdict(set)      # domain -> phishing URLs on the domain itself
    sources = [(PHISHING_LINKS_PATH, None), (PHIUSIIL_PATH, "0")]
    for path, phishing_label in sources:
        if not path.exists():
            continue
        with open(path, newline="", encoding="utf-8", errors="replace") as f:
            for row in csv.DictReader(f):
                if phishing_label is not None and row.get("label") != phishing_label:
                    continue
                url = row.get("url") or ""
                host = (_host(url) or "").removeprefix("www.")
                domain = split_domain(host)[0] if host else ""
                if host and host != domain:
                    hosts[domain].add(host)
                elif host and not redirect_target(url):
                    pages[domain].add(url.lower())
    shared |= {d for d, h in hosts.items() if len(h) >= SHARED_MIN_PHISHING_HOSTS}
    # Link shorteners, link-in-bio and file services: many phishing pages on
    # the bare domain. "domain/" marks the domain itself. The 100 most
    # popular sites are left out: their pages there are redirects.
    ranks = _load()[0]
    shared |= {d + "/" for d, u in pages.items()
               if len(u) >= SHARED_MIN_PHISHING_HOSTS and ranks.get(d, 10**9) > 100}
    os.makedirs(DATA_DIR, exist_ok=True)
    SHARED_HOSTING_PATH.write_text(
        "# Domains where anyone can get a subdomain: the Public Suffix List's private\n"
        f"# section plus domains with {SHARED_MIN_PHISHING_HOSTS}+ different phishing "
        "subdomains in the data.\n"
        f"# 'domain/' = {SHARED_MIN_PHISHING_HOSTS}+ phishing pages on the domain itself "
        "(shorteners, link-in-bio, files).\n"
        "# Built by phishscan download / phishscan train.\n"
        + "\n".join(sorted(shared)) + "\n", encoding="utf-8")
    print(f"Saved {len(shared):,} shared hosting domains to {SHARED_HOSTING_PATH}")
    return len(shared)


def main():
    os.makedirs(DATA_DIR, exist_ok=True)
    download_raw_urls()
    download_top_domains()
    download_phiusiil()
    download_phishing_links()
    download_tranco()
    download_public_suffixes()
    build_shared_hosting()


if __name__ == "__main__":
    main()
