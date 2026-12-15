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
build_legit_urls.py

Builds src/phishscan/datasets/legit_urls.csv: real, current pages (full
https URLs with paths) of popular websites, taken from the sitemaps those
sites publish for search engines.

Why: the public phishing datasets have plenty of phishing URLs with paths,
but their legitimate URLs are mostly bare homepages ("https://site.com").
A model trained on that learns "a URL with a path is phishing" and flags
pages like https://docs.djangoproject.com/en/5.0/. These URLs fix that.

Only robots.txt and sitemap files are read - never the pages themselves.

Run once (takes a few minutes), then commit the CSV:
    python scripts/build_legit_urls.py path/to/tranco_top.csv
"""

import csv
import gzip
import random
import re
import sys
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from urllib.parse import urlparse

SITES = 6000          # top Tranco sites to try
PER_SITE = 15         # URLs kept per site
MAX_BYTES = 5_000_000
TIMEOUT = 8           # seconds without data before giving up on a file
DEADLINE = 20         # seconds for a whole file, so a server that sends
                      # data very slowly can't hold a thread forever
OUT = Path(__file__).resolve().parents[1] / "src" / "phishscan" / "datasets" / "legit_urls.csv"
UA = "PhishScan dataset builder (reads robots.txt and sitemaps only)"
LOC = re.compile(rb"<loc>\s*(?:<!\[CDATA\[)?\s*(.*?)\s*(?:\]\]>)?\s*</loc>", re.I)


def fetch(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    end = time.monotonic() + DEADLINE
    chunks, size = [], 0
    with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
        while size < MAX_BYTES:
            if time.monotonic() > end:
                raise TimeoutError(f"{url} took longer than {DEADLINE}s")
            chunk = r.read(65536)
            if not chunk:
                break
            chunks.append(chunk)
            size += len(chunk)
    data = b"".join(chunks)[:MAX_BYTES]
    if data[:2] == b"\x1f\x8b":
        data = gzip.decompress(data)[:MAX_BYTES * 4]
    return data


def site_urls(domain: str) -> list:
    sitemaps = []
    try:
        robots = fetch(f"https://www.{domain}/robots.txt").decode("utf-8", "replace")
        sitemaps = re.findall(r"(?im)^\s*sitemap:\s*(\S+)", robots)
    except Exception:
        pass
    sitemaps = sitemaps[:3] or [f"https://www.{domain}/sitemap.xml", f"https://{domain}/sitemap.xml"]

    found = set()
    for sm in sitemaps:
        try:
            locs = [x.decode("utf-8", "replace") for x in LOC.findall(fetch(sm))]
        except Exception:
            continue
        pages = [u for u in locs if not re.search(r"\.xml(\.gz)?$", u, re.I)]
        if not pages and locs:   # a sitemap index: open two of its sitemaps
            for child in random.Random(domain).sample(locs, min(2, len(locs))):
                try:
                    pages += [x.decode("utf-8", "replace") for x in LOC.findall(fetch(child))]
                except Exception:
                    pass
        for u in pages:
            p = urlparse(u)
            host = (p.hostname or "").lower()
            if p.scheme in ("http", "https") and p.path not in ("", "/") and \
                    (host == domain or host.endswith("." + domain)) and len(u) < 500:
                found.add(u.replace("&amp;", "&"))
        if len(found) >= PER_SITE * 4:
            break
    found = sorted(found)
    return random.Random(domain).sample(found, min(PER_SITE, len(found)))


def main():
    tranco = Path(sys.argv[1])
    with open(tranco, newline="", encoding="utf-8") as f:
        rows = list(csv.reader(f))
    domains = [r[1] for r in rows[1:SITES + 1] if len(r) > 1]
    print(f"Reading sitemaps of {len(domains)} sites...")

    results, done = [], 0
    with ThreadPoolExecutor(32) as ex:
        futures = {ex.submit(site_urls, d): d for d in domains}
        for future in as_completed(futures):
            try:
                results += future.result()
            except Exception:
                pass
            done += 1
            if done % 500 == 0:
                print(f"  {done} sites, {len(results)} URLs", flush=True)
    results.sort()

    OUT.parent.mkdir(parents=True, exist_ok=True)
    with open(OUT, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["url"])
        w.writerows([u] for u in results)
    sites = len({urlparse(u).hostname for u in results})
    print(f"Saved {len(results)} URLs from {sites} hosts to {OUT}")


if __name__ == "__main__":
    main()
