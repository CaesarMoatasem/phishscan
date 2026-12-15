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
lookalike.py

Catches fake domains that imitate famous sites, which the lexical model
can't see: "ydoutube.com" looks like any ordinary short domain, but it is
youtube.com with one letter added.

It compares the URL's domain with the ~52k most popular domains in
data/top_domains.csv (Majestic Million):

  - typo:       one or two letters added, removed, swapped or changed
                (ydoutube.com, gogle.com, amazno.com)
  - homoglyph:  look-alike characters (amaz0n.com, paypa1.com, rnicrosoft.com)
  - new ending: a famous name with another ending (youtube.xyz)
  - brand:      a famous name inside someone else's domain
                (paypal-secure-login.verify-account.com)

A domain that is itself on the list is a known site and is never flagged.
"""

import csv
import re
from functools import lru_cache
from urllib.parse import parse_qsl, unquote, urlparse

from phishscan.config import PUBLIC_SUFFIX_PATH, SHARED_HOSTING_PATH, TOP_DOMAINS_PATH

# Only the most popular sites are worth imitating; comparing with all 52k
# would flag many harmless small domains that happen to be one letter apart.
TYPO_TARGETS = 1000      # top N domains checked for typos / homoglyphs
BRAND_TARGETS = 300      # top N names checked for "brand inside the domain"
MIN_NAME_LEN = 5         # shorter names (bing, ebay...) have too many neighbours

# A site in this top N, on no phishing list, is trusted: the model's text-only
# guess doesn't override it (github.com/login is not phishing).
TRUST_TOP = 1000

# ...except services where anyone can publish pages, files, forms or
# redirects: a phishing page there carries the famous domain's name.
# Registered domains (all their subdomains) and specific hosts.
USER_CONTENT = {
    # site builders, blogs, app hosting
    "blogspot.com", "blogger.com", "wordpress.com", "wp.com", "github.io",
    "githubusercontent.com", "gitlab.io", "wixsite.com", "weebly.com", "squarespace.com",
    "myshopify.com", "tumblr.com", "medium.com", "substack.com", "pages.dev", "workers.dev",
    "vercel.app", "netlify.app", "web.app", "firebaseapp.com", "appspot.com",
    "azurewebsites.net", "windows.net", "amazonaws.com", "cloudfront.net", "b-cdn.net",
    "aliyuncs.com", "googleusercontent.com", "googleapis.com", "notion.site", "canva.site",
    "canva.com", "webflow.io", "business.site", "square.site", "mystrikingly.com",
    "jimdo.com", "jimdofree.com", "tripod.com", "angelfire.com", "geocities.com", "webs.com",
    "fc2.com", "altervista.org", "narod.ru", "livejournal.com", "typepad.com", "ning.com",
    "readthedocs.io", "atlassian.net", "zendesk.com", "sharepoint.com", "translate.goog",
    "herokuapp.com", "repl.co", "glitch.me", "000webhostapp.com", "r2.dev", "ipfs.io",
    # forms, files, documents, pastes
    "jotform.com", "typeform.com", "surveymonkey.com", "list-manage.com", "mailchi.mp",
    "eepurl.com", "dropbox.com", "box.com", "mediafire.com", "1drv.ms", "sourceforge.net",
    "archive.org", "pastebin.com", "telegra.ph", "calameo.com", "issuu.com", "fliphtml5.com",
    "heyzine.com", "yumpu.com", "scribd.com", "padlet.com", "prezi.com", "imgur.com",
    "ibb.co", "linktr.ee", "heylink.me", "urldefense.com",
    # link shorteners and redirects
    "bit.ly", "goo.gl", "t.co", "tinyurl.com", "cutt.ly", "shorturl.at", "lnkd.in",
    "ow.ly", "is.gd", "wa.link", "wa.me", "fb.me", "m.me", "flic.kr", "g.co", "g.page",
    "share.google", "forms.gle", "t.me", "aka.ms", "amzn.to",
    # shared notes, documents and link-in-bio pages
    "notion.so", "docsend.com", "quip.com", "cognitoforms.com", "genial.ly", "linkr.bio",
    "taplink.cc", "bio.link", "bio.site", "beacons.ai", "mandrillapp.com", "odoo.com",
    "gravatar.com", "evernote.com",
}
USER_CONTENT_HOSTS = {
    "shoutout.wix.com",
    "sites.google.com", "docs.google.com", "drive.google.com", "script.google.com",
    "forms.office.com", "forms.microsoft.com", "onedrive.live.com", "web.archive.org",
    "storage.googleapis.com", "translate.google.com", "news.google.com",
    "storage.cloud.google.com", "express.adobe.com", "indd.adobe.com", "spark.adobe.com",
    "acrobat.adobe.com", "s.free.fr",
}

# Second-level suffixes such as co.uk / com.au, so "bbc.co.uk" -> name "bbc".
_SECOND_LEVEL = {"co", "com", "net", "org", "gov", "edu", "ac", "or", "ne", "go", "gob", "mil"}

# Characters (and pairs) people use to fake letters.
_HOMOGLYPHS = [("rn", "m"), ("vv", "w"), ("cl", "d"), ("0", "o"), ("1", "l"), ("i", "l"),
               ("3", "e"), ("4", "a"), ("5", "s"), ("7", "t"), ("8", "b"), ("9", "g"), ("$", "s")]

# Brand names that are also everyday words: too common inside harmless domains.
_COMMON_WORDS = {"apple", "amazon", "office", "target", "chase", "today", "times", "money",
                 "store", "email", "music", "video", "photo", "games", "local", "first",
                 "world", "global", "online", "digital", "media", "travel", "health",
                 "weather", "people", "secure", "account", "login", "support", "service", "pages"}


@lru_cache(maxsize=1)
def _public_suffixes() -> frozenset:
    """Multi-label public suffixes (co.uk, kiev.ua, qc.ca, ...) from the ICANN
    section of the Public Suffix List, if it has been downloaded."""
    try:
        text = PUBLIC_SUFFIX_PATH.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return frozenset()
    out = set()
    for line in text.split("===BEGIN PRIVATE DOMAINS===")[0].splitlines():
        line = line.strip().lower()
        if line and not line.startswith(("//", "!")):
            line = line.removeprefix("*.")
            if "." in line:
                out.add(line)
    return frozenset(out)


def split_domain(host: str):
    """'www.ydoutube.com' -> ('ydoutube.com', 'ydoutube', 'com');
    'shop.example.kiev.ua' -> ('example.kiev.ua', 'example', 'kiev.ua')."""
    host = host.lower().strip(".")
    if host.startswith("www."):
        host = host[4:]
    labels = host.split(".")
    if len(labels) < 2:
        return host, host, ""
    suffixes = _public_suffixes()
    if suffixes:
        for i in range(len(labels) - 2):
            if ".".join(labels[i + 1:]) in suffixes:
                return ".".join(labels[i:]), labels[i], ".".join(labels[i + 1:])
    if len(labels) >= 3 and len(labels[-1]) == 2 and labels[-2] in _SECOND_LEVEL:
        return ".".join(labels[-3:]), labels[-3], ".".join(labels[-2:])
    return ".".join(labels[-2:]), labels[-2], labels[-1]


def _host(url: str) -> str:
    url = url.strip()
    if "://" not in url:
        url = "http://" + url
    try:
        host = urlparse(url).hostname or ""
    except ValueError:
        return ""
    return "" if re.fullmatch(r"[\d.]+|\[?[0-9a-f:]+\]?", host) else host  # skip IPs


def _normalize(name: str) -> str:
    for fake, real in _HOMOGLYPHS:
        name = name.replace(fake, real)
    return name


def _distance(a: str, b: str, limit: int) -> int:
    """Damerau-Levenshtein distance (with swaps), giving up above `limit`."""
    if abs(len(a) - len(b)) > limit:
        return limit + 1
    prev2, prev = None, list(range(len(b) + 1))
    for i in range(1, len(a) + 1):
        cur = [i] + [0] * len(b)
        for j in range(1, len(b) + 1):
            cost = a[i - 1] != b[j - 1]
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                cur[j] = min(cur[j], prev2[j - 2] + 1)
        if min(cur) > limit:
            return limit + 1
        prev2, prev = prev, cur
    return prev[-1]


def _deletes(word: str, depth: int) -> set:
    """All strings made by removing up to `depth` letters (SymSpell index)."""
    out, edge = {word}, {word}
    for _ in range(depth):
        edge = {w[:i] + w[i + 1:] for w in edge for i in range(len(w))}
        out |= edge
    return out


@lru_cache(maxsize=1)
def _load():
    """Known domains, plus indexes of the popular names for fast lookups."""
    known, targets, seen = {}, [], set()
    if TOP_DOMAINS_PATH.exists():
        with open(TOP_DOMAINS_PATH, newline="", encoding="utf-8", errors="replace") as f:
            for row in csv.DictReader(f):
                domain = (row.get("Domain") or "").lower()
                if not domain:
                    continue
                known.setdefault(domain, len(known) + 1)  # domain -> popularity rank
                _, name, tld = split_domain(domain)
                if name not in seen and len(targets) < TYPO_TARGETS:
                    seen.add(name)
                    targets.append((name, domain, tld))
    by_name, by_glyph, by_delete = {}, {}, {}
    for rank, (name, domain, tld) in enumerate(targets):
        if len(name) < MIN_NAME_LEN:
            continue
        by_name.setdefault(name, (rank, domain, tld))
        by_glyph.setdefault(_normalize(name), (rank, name, domain))
        for d in _deletes(name, 1 if len(name) < 9 else 2):
            by_delete.setdefault(d, []).append((rank, name, domain))
    return known, targets, by_name, by_glyph, by_delete


def known_rank(url: str):
    """Popularity rank (1 = most popular) if the URL's site is on the list."""
    host = _host(url)
    if not host:
        return None
    known = _load()[0]
    return known.get(host.removeprefix("www.")) or known.get(split_domain(host)[0])


def trusted_site(url: str):
    """(domain, rank) if the URL is on one of the TRUST_TOP most popular sites
    and not on a service where anyone can publish pages; otherwise None."""
    host = _host(url)
    if not host:
        return None
    host = host.removeprefix("www.")
    domain = split_domain(host)[0]
    rank = _load()[0].get(domain)
    if not rank or rank > TRUST_TOP:
        return None
    if hosts_user_content(url) or redirect_target(url):
        return None
    return domain, rank


def redirect_target(url: str):
    """Host of another address the link passes the visitor on to, such as
    google.com/url?q=https://evil.example or ...?redirect=https://..., or None."""
    try:
        query = urlparse(url if "://" in url else "http://" + url).query
    except ValueError:
        return None
    for _, value in parse_qsl(query, keep_blank_values=True):
        value = unquote(value).strip()
        if value.lower().startswith(("http://", "https://", "//")):
            host = _host(value if "://" in value else "http:" + value)
            own = _host(url)
            if host and own and split_domain(host)[0] != split_domain(own)[0]:
                return host
    return None


@lru_cache(maxsize=1)
def _shared_hosting() -> frozenset:
    """Domains where anyone can get a subdomain (data/shared_hosting.txt)."""
    try:
        lines = SHARED_HOSTING_PATH.read_text(encoding="utf-8").splitlines()
    except OSError:
        return frozenset()
    return frozenset(ln.strip().lower() for ln in lines if ln.strip() and not ln.startswith("#"))


def hosts_user_content(url: str) -> bool:
    """True for services where anyone can publish pages (docs.google.com,
    a subdomain of duckdns.org or pages.dev...)."""
    host = (_host(url) or "").removeprefix("www.")
    if not host:
        return False
    domain = split_domain(host)[0]
    if domain in USER_CONTENT or host in USER_CONTENT_HOSTS \
            or any(host.endswith("." + h) for h in USER_CONTENT_HOSTS):
        return True
    shared = _shared_hosting()
    if domain + "/" in shared:            # pages on the domain itself (bit.do/...)
        return True
    labels = host.split(".")
    return any(".".join(labels[i:]) in shared for i in range(1, len(labels) - 1))


def check(url: str):
    """A dict describing the imitation, or None.

    {"kind": "typo"|"homoglyph"|"new ending"|"brand", "of": "youtube.com",
     "domain": "ydoutube.com", "message": "...", "strong": bool}
    `strong` means it decides the verdict (typo/homoglyph/new ending);
    a brand name inside a domain is only a red flag.
    """
    host = _host(url)
    if not host:
        return None
    known, targets, by_name, by_glyph, by_delete = _load()
    if not targets:
        return None
    domain, name, tld = split_domain(host)
    if domain in known or host.removeprefix("www.") in known:
        return None

    # Same name, other ending. Country endings (.de, .co.uk) are usually the
    # brand's own sites, so only other endings count.
    if name in by_name:  # (only the top TYPO_TARGETS names)
        rank, t_domain, _ = by_name[name]
        if len(tld.split(".")[-1]) > 2 :
            return _hit("new ending", t_domain, domain,
                        f"Uses the name of {t_domain} with a different ending (.{tld})")
        return None

    glyph = by_glyph.get(_normalize(name))
    if glyph:
        return _hit("homoglyph", glyph[2], domain,
                    f"Imitates {glyph[2]} with look-alike characters ({domain})")

    found = []
    for d in _deletes(name, 2):
        for rank, t_name, t_domain in by_delete.get(d, ()):
            limit = 1 if len(t_name) < 9 else 2
            dist = _distance(name, t_name, limit)
            if dist <= limit:
                found.append((rank, dist, t_domain))
    if found:
        rank, dist, t_domain = min(found)
        return _hit("typo", t_domain, domain,
                    f"Looks like {t_domain} with {'a letter' if dist == 1 else 'letters'} "
                    f"changed ({domain}) - a common fake-site trick")

    # A famous name as a whole word somewhere in the host:
    # paypal-secure-login.verify-account.com, paypal.com.evil.net
    words = set(re.split(r"[.\-]", host))
    # A disguised brand inside a longer domain (amaz0n-account-update.com)
    # is never innocent, even for brands that are also everyday words.
    for word in words:
        if len(word) < MIN_NAME_LEN:
            continue
        glyph = by_glyph.get(_normalize(word))
        if glyph and glyph[0] < BRAND_TARGETS and word != glyph[1]:
            return _hit("homoglyph", glyph[2], domain,
                        f"Uses '{word}', a disguised spelling of {glyph[1]}, but the site "
                        f"is {domain}, not {glyph[2]}")
    for t_name, t_domain, _ in targets[:BRAND_TARGETS]:
        if (len(t_name) >= MIN_NAME_LEN and t_name not in _COMMON_WORDS and t_name in words
                and not t_domain.endswith((".gov", ".edu"))):
            return _hit("brand", t_domain, domain,
                        f"Uses the name '{t_name}' but the site is {domain}, not {t_domain}",
                        strong=False)
    return None


def _hit(kind, of, domain, message, strong=True):
    return {"kind": kind, "of": of, "domain": domain, "message": message, "strong": strong}
