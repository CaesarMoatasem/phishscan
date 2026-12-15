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
investigate.py

Step-by-step checks of a URL, on top of the model's verdict. None of them
opens the web page itself:

  1. HTTP or HTTPS        is the connection encrypted?
  2. Famous-site check    a well-known site, or a lookalike of one?
  3. Phishing lists       on OpenPhish or Phishing.Database right now, and
                          on Google Safe Browsing (with a free API key)?
  4. Domain exists (DNS)  does the name lead to a server, and which IP?
  5. IP owner             who runs the network behind that IP (RDAP)?
  6. Domain age           when was the domain registered (RDAP)?
  7. HTTPS certificate    is the server's certificate valid for this name?

Checks 3-7 go online: the domain is looked up in DNS and on rdap.org, the
server is asked for its certificate (port 443, no page is requested), and
the public phishing lists are downloaded and cached in data/blocklists/.
With GOOGLE_SAFE_BROWSING_API_KEY set (in .env), the URL is also sent to
Google's Safe Browsing Lookup API.
Run with online=False (phishscan --offline) to skip them.

Each check is {"step", "name", "status", "finding"} where status is
ok / info / warn / bad / skipped.
"""

import ipaddress
import json
import os
import urllib.error
import urllib.parse
import socket
import ssl
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from urllib.parse import urlparse

from phishscan import lookalike
from phishscan.config import DATA_DIR

TIMEOUT = 10  # seconds for each network request
USER_AGENT = "PhishScan URL checker"
BLOCKLIST_DIR = DATA_DIR / "blocklists"
BLOCKLISTS = {
    # name: (url, file, refresh after seconds)
    "OpenPhish": ("https://openphish.com/feed.txt", "openphish.txt", 3 * 3600),
    "Phishing.Database": (
        "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/"
        "master/phishing-domains-ACTIVE.txt", "phishing_database.txt", 24 * 3600),
}
SENSITIVE_WORDS = ("login", "log-in", "signin", "sign-in", "verify", "account",
                   "password", "passwd", "bank", "secure", "update", "wallet", "billing")


def _check(step, name, status, finding):
    return {"step": step, "name": name, "status": status, "finding": finding}


def _parse(url: str):
    url = url.strip()
    if "://" not in url:
        return None, urlparse("http://" + url)
    p = urlparse(url)
    return p.scheme.lower(), p


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def _get(url: str, timeout=TIMEOUT, tries: int = 2) -> bytes:
    """GET with one retry: the first answer from a registry is often slow."""
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT,
                                               "Accept": "application/rdap+json, */*"})
    for attempt in range(tries):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.read()
        except urllib.error.HTTPError:
            raise                       # a real answer (e.g. 404 = not registered)
        except OSError:
            if attempt == tries - 1:
                raise


# --- 1. HTTP or HTTPS --------------------------------------------------------

def check_scheme(url: str):
    scheme, p = _parse(url)
    name = "HTTP or HTTPS"
    sensitive = any(w in url.lower() for w in SENSITIVE_WORDS)
    if scheme == "https":
        return _check(1, name, "ok",
                      "Uses HTTPS: the connection is encrypted, so others on the network "
                      "can't read what you send. HTTPS alone does not prove the site is "
                      "honest - phishing sites get free certificates too.")
    if scheme == "http":
        if sensitive:
            return _check(1, name, "bad",
                          "Uses plain HTTP (not encrypted) on a page that looks like it asks "
                          "for a login or account details. Anything typed there can be read "
                          "on the network. Real login pages always use HTTPS.")
        return _check(1, name, "warn",
                      "Uses plain HTTP: the connection is not encrypted, so passwords or "
                      "card numbers typed there could be read by others on the network.")
    if scheme is None:
        return _check(1, name, "info",
                      "No http:// or https:// given; a browser would add it. "
                      "Check for the padlock (HTTPS) before typing anything.")
    return _check(1, name, "warn", f"Uses the unusual scheme '{scheme}:'.")


# --- 2. Famous site or lookalike ---------------------------------------------

def check_lookalike(url: str):
    name = "Famous site or lookalike"
    target = lookalike.redirect_target(url)
    if target:
        return _check(2, name, "warn",
                      f"This link passes you on to another address, {target}. A "
                      "famous site's name at the start says nothing about where you "
                      "end up - judge the link by its destination.")
    trusted = lookalike.trusted_site(url)
    if trusted:
        domain, rank = trusted
        c = _check(2, name, "ok",
                   f"{domain} is one of the most popular websites in the world "
                   f"(rank {rank:,}), so it's trusted unless it's on a phishing list.")
        c["trusted"] = True
        return c
    if lookalike.hosts_user_content(url):
        return _check(2, name, "warn",
                      "This is a service where anyone can publish pages, files or forms "
                      "(for example Google Docs, GitHub Pages, Firebase or a link "
                      "shortener). Its famous name doesn't vouch for this page - "
                      "phishers use such services often.")
    rank = lookalike.known_rank(url)
    if rank:
        c = _check(2, name, "ok",
                   f"The domain is a known site (popularity rank {rank:,} of "
                   f"the top ~52,000).")
        c["known_rank"] = rank
        return c
    hit = lookalike.check(url)
    if hit and hit["strong"]:
        return _check(2, name, "bad", hit["message"] + ".")
    if hit:
        return _check(2, name, "warn", hit["message"] + ".")
    return _check(2, name, "info",
                  "Not one of the ~52,000 most popular sites, and it doesn't imitate "
                  "a famous one.")


# --- 3. Phishing lists -------------------------------------------------------

SAFE_BROWSING_URL = "https://safebrowsing.googleapis.com/v4/threatMatches:find"
SAFE_BROWSING_THREATS = {
    "SOCIAL_ENGINEERING": "phishing / deceptive site",
    "MALWARE": "malware",
    "UNWANTED_SOFTWARE": "unwanted software",
    "POTENTIALLY_HARMFUL_APPLICATION": "harmful app",
}


def safe_browsing(url: str):
    """Ask Google Safe Browsing about the URL.

    Returns ("listed", [threat names]), ("clean", None), ("no key", None)
    or ("error", message). Needs GOOGLE_SAFE_BROWSING_API_KEY.
    """
    key = os.environ.get("GOOGLE_SAFE_BROWSING_API_KEY", "").strip()
    if not key:
        return "no key", None
    from phishscan import __version__
    body = {
        "client": {"clientId": "phishscan", "clientVersion": __version__},
        "threatInfo": {
            "threatTypes": list(SAFE_BROWSING_THREATS),
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url.strip()}],
        },
    }
    req = urllib.request.Request(
        f"{SAFE_BROWSING_URL}?key={urllib.parse.quote(key)}",
        data=json.dumps(body).encode(), method="POST",
        headers={"Content-Type": "application/json", "User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
            data = json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        if e.code in (400, 403):
            return "error", "Google rejected the API key (check GOOGLE_SAFE_BROWSING_API_KEY)"
        if e.code == 429:
            return "error", "the daily Google Safe Browsing quota is used up"
        return "error", f"Google Safe Browsing answered HTTP {e.code}"
    except (OSError, ValueError):
        return "error", "Google Safe Browsing didn't answer"
    threats = sorted({SAFE_BROWSING_THREATS.get(m.get("threatType"), m.get("threatType", "?"))
                      for m in data.get("matches", [])})
    return ("listed", threats) if threats else ("clean", None)


def _blocklist(name: str) -> set:
    url, file, max_age = BLOCKLISTS[name]
    path = BLOCKLIST_DIR / file
    fresh = path.exists() and time.time() - path.stat().st_mtime < max_age
    if not fresh:
        try:
            data = _get(url, timeout=20)
            BLOCKLIST_DIR.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        except OSError:
            if not path.exists():
                raise
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    return {ln.strip().lower().rstrip("/") for ln in lines if ln.strip() and not ln.startswith("#")}


def check_blocklists(url: str):
    name = "Known phishing lists"
    google, google_detail = safe_browsing(url)
    if google == "listed":
        return _check(3, name, "bad",
                      f"Google Safe Browsing lists this URL as dangerous "
                      f"({', '.join(google_detail)}). Chrome, Firefox and Safari warn "
                      "before opening it.")
    _, p = _parse(url)
    host = (p.hostname or "").lower()
    domain = lookalike.split_domain(host)[0]
    famous = lookalike.known_rank(url) is not None
    found, failed = [], []
    for list_name in BLOCKLISTS:
        try:
            entries = _blocklist(list_name)
        except OSError:
            failed.append(list_name)
            continue
        full = url.strip().lower().rstrip("/")
        if list_name == "OpenPhish":   # a list of full URLs
            hosts = {urlparse(e).hostname for e in entries if "://" in e}
            if full in entries or host in hosts or (not famous and domain in hosts):
                found.append(list_name)
        elif host in entries or host.removeprefix("www.") in entries or \
                (not famous and domain in entries):
            found.append(list_name)
    if found:
        return _check(3, name, "bad",
                      f"Listed as an active phishing site on {' and '.join(found)}.")
    checked = [n for n in BLOCKLISTS if n not in failed]
    if google == "clean":
        checked.append("Google Safe Browsing")
    if not checked:
        return _check(3, name, "skipped", "Couldn't reach the phishing lists (offline?).")
    note = ""
    if google == "no key":
        note = (" Add a free Google Safe Browsing key for a stronger check "
                "(phishscan config).")
    elif google == "error":
        note = f" (Google Safe Browsing not checked: {google_detail}.)"
    return _check(3, name, "ok",
                  f"Not on {', '.join(checked[:-1]) + ' or ' if len(checked) > 1 else ''}"
                  f"{checked[-1]} (lists of known dangerous sites). New phishing sites "
                  f"often aren't listed yet.{note}")


# --- 4 / 5. DNS and IP owner -------------------------------------------------

def _resolve(host: str) -> list:
    with ThreadPoolExecutor(1) as ex:
        infos = ex.submit(socket.getaddrinfo, host, None).result(timeout=TIMEOUT)
    return sorted({i[4][0] for i in infos})


def check_dns(host: str):
    name = "Domain exists (DNS)"
    if _is_ip(host):
        ip = ipaddress.ip_address(host.strip("[]"))
        if ip.is_private or ip.is_loopback or ip.is_link_local:
            return _check(4, name, "warn",
                          f"The link uses the raw address {ip}, which is a private/local "
                          "network address, not a public website."), [str(ip)]
        return _check(4, name, "warn",
                      f"The link uses the raw IP address {ip} instead of a name. Real "
                      "companies use domain names; raw IPs hide who runs the site."), [str(ip)]
    try:
        ips = _resolve(host)
    except socket.gaierror:
        return _check(4, name, "bad",
                      f"{host} does not exist (no DNS record). The link is broken or made "
                      "up, or the site was already taken down."), []
    except Exception:
        return _check(4, name, "skipped", "The DNS lookup didn't answer in time."), []
    bad = [ip for ip in ips if not ipaddress.ip_address(ip).is_global]
    if bad:
        # A real public site never resolves to 127.0.0.1, ::1, 0.0.0.0 or a
        # private range. Networks and internet providers that block a site
        # through DNS answer exactly like that (often with the address of
        # their own "blocked" page next to it), so none of the addresses
        # can be trusted to be the site's real server.
        others = [ip for ip in ips if ip not in bad]
        extra = (f" It also gave {', '.join(others[:3])}, which is probably the "
                 "provider's own block page, not the site's server.") if others else ""
        c = _check(4, name, "warn",
                   f"{host} points to a private/local address ({', '.join(bad)}), not to "
                   "a public website. This usually means your network or internet "
                   "provider blocks the site through DNS (a 'sinkhole'), so its real "
                   f"address can't be seen from here.{extra}")
        c["blocked"] = True
        return c, ips
    shown = ", ".join(ips[:3]) + (" ..." if len(ips) > 3 else "")
    return _check(4, name, "ok", f"{host} exists and points to {shown}."), ips


def _vcard_name(entity: dict):
    for item in (entity.get("vcardArray") or [None, []])[1]:
        if item and item[0] == "fn" and item[3]:
            return item[3]
    return None


def check_ip_owner(ips: list, blocked: bool = False):
    name = "Who runs the server (IP owner)"
    if not ips:
        return _check(5, name, "skipped", "No IP address to look up.")
    if blocked:
        # Looking up the other address would name the blocking provider
        # as if it ran the site.
        return _check(5, name, "skipped",
                      "Not looked up: the DNS answer looks blocked or sinkholed by your "
                      "network or internet provider (see step 4), so it doesn't show the "
                      "site's real server or its owner.")
    ip = ips[0]
    if not ipaddress.ip_address(ip).is_global:
        return _check(5, name, "info", f"{ip} is a private address; it has no public owner.")
    try:
        data = json.loads(_get(f"https://rdap.org/ip/{ip}"))
    except Exception:
        return _check(5, name, "skipped", f"Couldn't look up who owns {ip}.")
    owner = None
    for ent in data.get("entities", []):
        if "registrant" in ent.get("roles", []) or owner is None:
            owner = _vcard_name(ent) or owner
    parts = [p for p in (data.get("name"), owner) if p]
    where = f", country {data['country']}" if data.get("country") else ""
    return _check(5, name, "info",
                  f"{ip} belongs to the network {' / '.join(p.rstrip('.') for p in parts) or 'unknown'}{where}.")


# --- 6. Domain age -----------------------------------------------------------

def _today():
    return datetime.now(timezone.utc).date()


def _age_text(created, today) -> str:
    """Whole years and months, rounded down: 2016-04-14 to 2026-12-15 is
    '10 years and 8 months', never '11 years'."""
    months = (today.year - created.year) * 12 + today.month - created.month
    if today.day < created.day:
        months -= 1
    years, months = divmod(max(months, 0), 12)
    unit = lambda n, word: f"{n} {word}" + ("" if n == 1 else "s")
    if years and months:
        return f"{unit(years, 'year')} and {unit(months, 'month')}"
    if years:
        return unit(years, "year")
    return unit(months, "month")

def check_domain_age(host: str):
    name = "Domain age"
    if _is_ip(host):
        return _check(6, name, "skipped", "The link has no domain name.")
    domain = lookalike.split_domain(host)[0]
    try:
        data = json.loads(_get(f"https://rdap.org/domain/{domain}"))
    except urllib.error.HTTPError as e:
        if e.code == 404:
            try:
                answer = e.read().decode("utf-8", "replace")
            except Exception:
                answer = ""
            if "No RDAP service" in answer:
                # Some registries (.de, .eg, ...) don't publish registration
                # data over RDAP at all; that says nothing about the domain.
                tld = domain.rsplit(".", 1)[-1]
                c = _check(6, name, "skipped",
                           f"The .{tld} registry doesn't publish registration dates "
                           "online (no RDAP service), so the age is unknown.")
                c["no_rdap"] = True
                return c
            return _check(6, name, "bad",
                          f"{domain} is not registered at all - nobody owns this name.")
        return _check(6, name, "skipped", f"The registry for {domain} didn't answer.")
    except Exception:
        return _check(6, name, "skipped", f"Couldn't find the registration date of {domain}.")
    dates = [e.get("eventDate") for e in data.get("events", [])
             if e.get("eventAction") == "registration"]
    if not dates:
        return _check(6, name, "skipped", f"The registry doesn't publish when {domain} was created.")
    created = datetime.fromisoformat(dates[0].replace("Z", "+00:00"))
    days = (datetime.now(timezone.utc) - created).days
    when = created.date().isoformat()
    if days < 30:
        return _check(6, name, "bad",
                      f"{domain} was registered only "
                      f"{'less than a day' if days == 0 else '1 day' if days == 1 else f'{days} days'}"
                      f" ago ({when}). Most "
                      "phishing domains are used within days of being registered.")
    if days < 180:
        return _check(6, name, "warn",
                      f"{domain} is young: registered {days} days ago ({when}).")
    c = _check(6, name, "ok",
               f"{domain} was registered {_age_text(created.date(), _today())} ago ({when}).")
    c["age_days"] = days
    return c


# --- 7. HTTPS certificate ----------------------------------------------------

def _tls_context() -> ssl.SSLContext:
    """Verify certificates like a browser does: with the operating system's
    own verifier (truststore) where available, which also fetches missing
    intermediate certificates. Python's built-in store can't, and would call
    valid sites such as docs.djangoproject.com invalid."""
    try:
        import truststore
        return truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    except Exception:
        return ssl.create_default_context()


def check_certificate(host: str, port: int = 443):
    name = "HTTPS certificate"
    ctx = _tls_context()
    try:
        with socket.create_connection((host, port), timeout=TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                cert = tls.getpeercert()
    except ssl.SSLCertVerificationError as e:
        reason = getattr(e, "verify_message", None) or str(e)
        return _check(7, name, "bad",
                      f"The server's certificate is NOT valid ({reason}). A browser would "
                      "show a security warning - don't continue past it.")
    except (TimeoutError, socket.timeout, ConnectionResetError, ConnectionAbortedError):
        return _check(7, name, "skipped",
                      "The server didn't complete an HTTPS connection in time, so its "
                      "certificate couldn't be checked.")
    except ConnectionRefusedError:
        return _check(7, name, "warn",
                      "The server doesn't offer HTTPS, so the site can only be used "
                      "unencrypted.")
    except (ssl.SSLError, OSError) as e:
        return _check(7, name, "warn",
                      f"Couldn't set up a secure HTTPS connection ({e.__class__.__name__}).")
    issuer = dict(x[0] for x in cert.get("issuer", ()))
    who = issuer.get("organizationName") or issuer.get("commonName") or "unknown"
    until = cert.get("notAfter", "")
    try:
        until = datetime.strptime(until, "%b %d %H:%M:%S %Y %Z").date().isoformat()
    except ValueError:
        pass
    return _check(7, name, "ok",
                  f"Valid certificate for {host}, issued by {who}, valid until {until}. "
                  "(This proves the connection is private, not that the owner is honest.)")


# --- all together -------------------------------------------------------------

def investigate(url: str, online: bool = True) -> list:
    """Run every check and return them in step order."""
    _, p = _parse(url)
    host = (p.hostname or "").lower()
    checks = [check_scheme(url), check_lookalike(url)]
    if not online:
        for step, name in ((3, "Known phishing lists"), (4, "Domain exists (DNS)"),
                           (5, "Who runs the server (IP owner)"), (6, "Domain age"),
                           (7, "HTTPS certificate")):
            checks.append(_check(step, name, "skipped", "Skipped (offline mode)."))
        return checks
    if not host:
        return checks + [_check(4, "Domain exists (DNS)", "bad", "The link has no host name.")]

    with ThreadPoolExecutor(4) as ex:
        lists = ex.submit(check_blocklists, url)
        age = ex.submit(check_domain_age, host)
        dns_check, ips = check_dns(host)
        blocked = bool(dns_check.get("blocked"))
        owner = ex.submit(check_ip_owner, ips, blocked)
        public = [ip for ip in ips if ipaddress.ip_address(ip).is_global]
        if public and not blocked:
            cert = ex.submit(check_certificate, host, p.port or 443)
        checks += [lists.result(), dns_check, owner.result(), age.result()]
        if public and not blocked:
            checks.append(cert.result())
        elif blocked:
            checks.append(_check(7, "HTTPS certificate", "skipped",
                                 "Not checked: the DNS answer looks blocked by your network "
                                 "or provider (see step 4), so the real server can't be "
                                 "reached from here."))
        elif ips:
            checks.append(_check(7, "HTTPS certificate", "skipped",
                                 "Not checked: the address is on a private network."))
        else:
            checks.append(_check(7, "HTTPS certificate", "skipped",
                                 "No server to ask (the domain doesn't resolve)."))
    return checks


def summarize(checks: list):
    """(verdict the checks decide or None, reason, red flags).

    "Phishing" when the URL is on a phishing list or imitates a famous
    site; "Legitimate" when it is a trusted top site and no check found
    anything bad, or an established site (see _established); otherwise
    None (the model's verdict stands).
    """
    flags = [c["finding"] for c in checks if c["status"] in ("bad", "warn")]
    for c in checks:
        if c["status"] == "bad" and c["step"] == 3:
            return "Phishing", "listed on a public phishing list", flags
        if c["status"] == "bad" and c["step"] == 2:
            return "Phishing", "imitates a famous website", flags
    if any(c.get("trusted") for c in checks) and not any(c["status"] == "bad" for c in checks):
        return "Legitimate", "one of the most popular websites, on no phishing list", flags
    if _established(checks):
        return "Legitimate", ("an established, well-known website with a valid "
                              "certificate and on no phishing list"), flags
    return None, None, flags


ESTABLISHED_DAYS = 2 * 365
# Where the registry publishes no dates (.de, .eg, ...), a site must be
# this popular instead.
ESTABLISHED_TOP_WITHOUT_AGE = 10_000


def _established(checks: list) -> bool:
    """A known site (top ~52,000) registered 2+ years ago - or a top-10,000
    site whose registry publishes no dates - with a valid certificate, on no
    phishing list, and no check found anything wrong. Needs the online
    checks: offline the model's verdict stands."""
    by_step = {c["step"]: c for c in checks}
    rank = by_step.get(2, {}).get("known_rank")
    age = by_step.get(6, {})
    old_enough = (age.get("age_days", 0) >= ESTABLISHED_DAYS
                  or (age.get("no_rdap") and rank and rank <= ESTABLISHED_TOP_WITHOUT_AGE))
    return (bool(rank) and bool(old_enough)
            and by_step.get(3, {}).get("status") == "ok"
            and by_step.get(7, {}).get("status") == "ok"
            and all(c["status"] in ("ok", "info") or c.get("no_rdap") for c in checks))
