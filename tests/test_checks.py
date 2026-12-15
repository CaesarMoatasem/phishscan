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

"""Rules that let the step-by-step checks overrule the model."""

import io
import socket
import ssl
import urllib.error

from phishscan import investigate, lookalike


def _checks(override=None):
    """A full set of online checks for an established, known site."""
    checks = {
        1: investigate._check(1, "HTTP or HTTPS", "ok", "Uses HTTPS."),
        2: dict(investigate._check(2, "Famous site or lookalike", "ok", "Known site."),
                known_rank=1806),
        3: investigate._check(3, "Known phishing lists", "ok", "Not listed."),
        4: investigate._check(4, "Domain exists (DNS)", "ok", "Exists."),
        5: investigate._check(5, "Who runs the server (IP owner)", "info", "FASTLY."),
        6: dict(investigate._check(6, "Domain age", "ok", "22 years."), age_days=8000),
        7: investigate._check(7, "HTTPS certificate", "ok", "Valid."),
    }
    checks.update(override or {})
    return [checks[k] for k in sorted(checks)]


def test_established_site_overrules_the_model():
    verdict, reason, _ = investigate.summarize(_checks())
    assert verdict == "Legitimate" and "established" in reason


def test_established_needs_every_check_to_pass():
    young = dict(investigate._check(6, "Domain age", "ok", "1 year."), age_days=400)
    bad_cert = investigate._check(7, "HTTPS certificate", "bad", "Expired.")
    no_cert = investigate._check(7, "HTTPS certificate", "skipped", "No answer.")
    lists_down = investigate._check(3, "Known phishing lists", "skipped", "Offline.")
    unknown = investigate._check(2, "Famous site or lookalike", "ok", "Not a known site.")
    http = investigate._check(1, "HTTP or HTTPS", "warn", "Plain HTTP.")
    for override in ({6: young}, {7: bad_cert}, {7: no_cert}, {3: lists_down},
                     {2: unknown}, {1: http}):
        assert investigate.summarize(_checks(override))[0] is None, override


def test_unknown_age_is_enough_only_for_very_popular_sites():
    no_rdap = dict(investigate._check(6, "Domain age", "skipped", "No RDAP."), no_rdap=True)
    popular = dict(investigate._check(2, "Famous site or lookalike", "ok", "Known."),
                   known_rank=1636)
    rare = dict(popular, known_rank=30_000)
    assert investigate.summarize(_checks({2: popular, 6: no_rdap}))[0] == "Legitimate"
    assert investigate.summarize(_checks({2: rare, 6: no_rdap}))[0] is None


def test_shared_hosting_subdomains_are_never_vouched_for():
    assert lookalike.hosts_user_content("https://paypal-login.duckdns.org/x")
    assert lookalike.hosts_user_content("https://a.b.pages.dev/")
    assert not lookalike.hosts_user_content("https://www.duckdns.org/")   # the service itself
    assert not lookalike.hosts_user_content("https://docs.djangoproject.com/en/5.0/")
    check = investigate.check_lookalike("https://secure-update.duckdns.org/login")
    assert check["status"] == "warn" and not check.get("known_rank")


def test_registry_without_rdap_is_not_called_unregistered(monkeypatch):
    def no_service(url):
        raise urllib.error.HTTPError(url, 404, "Not Found", {}, io.BytesIO(
            b'{"errorCode":404,"title":"No RDAP service is available for this resource"}'))
    monkeypatch.setattr(investigate, "_get", no_service)
    c = investigate.check_domain_age("www.uni-heidelberg.de")
    assert c["status"] == "skipped" and c["no_rdap"] and ".de registry" in c["finding"]

    def not_found(url):
        raise urllib.error.HTTPError(url, 404, "Not Found", {}, io.BytesIO(b"{}"))
    monkeypatch.setattr(investigate, "_get", not_found)
    assert investigate.check_domain_age("nobody-owns-this-name.com")["status"] == "bad"


def test_certificate_timeouts_and_bad_certificates(monkeypatch):
    def timeout(*a, **k):
        raise TimeoutError("timed out")
    monkeypatch.setattr(socket, "create_connection", timeout)
    assert investigate.check_certificate("slow.example")["status"] == "skipped"

    def refused(*a, **k):
        raise ConnectionRefusedError()
    monkeypatch.setattr(socket, "create_connection", refused)
    assert investigate.check_certificate("plain.example")["status"] == "warn"

    class _Sock:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    class _Context:
        def wrap_socket(self, sock, server_hostname):
            e = ssl.SSLCertVerificationError("certificate has expired")
            e.verify_message = "certificate has expired"
            raise e
    monkeypatch.setattr(socket, "create_connection", lambda *a, **k: _Sock())
    monkeypatch.setattr(investigate, "_tls_context", lambda: _Context())
    c = investigate.check_certificate("expired.example")
    assert c["status"] == "bad" and "expired" in c["finding"]


def test_build_shared_hosting(monkeypatch, tmp_path):
    from phishscan import download_dataset as dd
    psl = tmp_path / "psl.dat"
    psl.write_text("// ===BEGIN ICANN DOMAINS===\ncom\n"
                   "// ===BEGIN PRIVATE DOMAINS===\n// DuckDNS\nduckdns.org\n*.compute.example\n",
                   encoding="utf-8")
    links = tmp_path / "links.csv"
    links.write_text("url\n" + "".join(f"https://user{i}.freehost.example/login\n"
                                       f"https://short.example/x{i}\n"
                                       for i in range(12))
                     + "https://a.fewsubs.example/\nhttps://b.fewsubs.example/\n",
                     encoding="utf-8")
    out = tmp_path / "shared.txt"
    monkeypatch.setattr(dd, "PUBLIC_SUFFIX_PATH", psl)
    monkeypatch.setattr(dd, "PHISHING_LINKS_PATH", links)
    monkeypatch.setattr(dd, "PHIUSIIL_PATH", tmp_path / "missing.csv")
    monkeypatch.setattr(dd, "SHARED_HOSTING_PATH", out)
    monkeypatch.setattr(dd, "DATA_DIR", tmp_path)
    assert dd.build_shared_hosting() == 4
    names = {ln for ln in out.read_text().splitlines() if not ln.startswith("#")}
    assert names == {"duckdns.org", "compute.example", "freehost.example", "short.example/"}
    assert "com" not in names


def test_redirect_links_are_judged_by_their_destination():
    url = "https://www.google.com/url?q=https://paypal-verify.example/login"
    assert lookalike.redirect_target(url) == "paypal-verify.example"
    assert lookalike.trusted_site(url) is None
    check = investigate.check_lookalike(url)
    assert check["status"] == "warn" and "paypal-verify.example" in check["finding"]
    assert lookalike.redirect_target("https://www.google.com/search?q=phishing") is None
    assert lookalike.redirect_target(
        "https://accounts.google.com/signin?continue=https://mail.google.com/") is None


def test_pages_on_shorteners_are_user_content(monkeypatch, tmp_path):
    shared = tmp_path / "shared.txt"
    shared.write_text("bit.do/\nduckdns.org\n", encoding="utf-8")
    monkeypatch.setattr(lookalike, "SHARED_HOSTING_PATH", shared)
    lookalike._shared_hosting.cache_clear()
    assert lookalike.hosts_user_content("https://bit.do/abc123")
    assert not lookalike.hosts_user_content("https://github.com/login")
    lookalike._shared_hosting.cache_clear()


def test_public_suffixes_split_domains_correctly():
    assert lookalike.split_domain("reddiplom.in.ua") == ("reddiplom.in.ua", "reddiplom", "in.ua")
    assert lookalike.split_domain("shop.example.kiev.ua")[0] == "example.kiev.ua"
    assert lookalike.split_domain("www.bbc.co.uk") == ("bbc.co.uk", "bbc", "co.uk")
    assert lookalike.split_domain("www.cu.edu.eg")[0] == "cu.edu.eg"
    assert lookalike.split_domain("mail.google.com") == ("google.com", "google", "com")
    assert lookalike.split_domain("duckdns.org")[0] == "duckdns.org"


def test_domain_age_is_rounded_down():
    from datetime import date
    # The scan report that showed "11 years ago" for this date.
    assert investigate._age_text(date(2016, 4, 14), date(2026, 12, 15)) == "10 years and 8 months"
    assert investigate._age_text(date(2016, 4, 14), date(2026, 4, 13)) == "9 years and 11 months"
    assert investigate._age_text(date(2016, 4, 14), date(2026, 4, 14)) == "10 years"
    assert investigate._age_text(date(2025, 11, 15), date(2026, 12, 15)) == "1 year and 1 month"
    assert investigate._age_text(date(2026, 6, 1), date(2026, 12, 15)) == "6 months"


def test_domain_age_finding_uses_years_and_months(monkeypatch):
    from datetime import date
    answer = b'{"events": [{"eventAction": "registration", "eventDate": "2016-04-14T00:00:00Z"}]}'
    monkeypatch.setattr(investigate, "_get", lambda url, **kw: answer)
    monkeypatch.setattr(investigate, "_today", lambda: date(2026, 12, 15))
    c = investigate.check_domain_age("dvr091lmp0.simafumigaciones.com")
    assert c["status"] == "ok"
    assert "registered 10 years and 8 months ago (2016-04-14)" in c["finding"]


def test_dns_sinkhole_makes_steps_4_5_and_7_agree(monkeypatch):
    # An internet provider blocking a site through DNS: ::1 plus the
    # address of its own block page (seen for ledger-start-download.pages.dev).
    monkeypatch.setattr(investigate, "_resolve", lambda host: ["213.14.227.50", "::1"])
    looked_up = []
    monkeypatch.setattr(investigate, "_get", lambda url, **kw: looked_up.append(url) or b"{}")
    monkeypatch.setattr(investigate, "check_blocklists",
                        lambda url: investigate._check(3, "Known phishing lists", "ok", "Not listed."))
    monkeypatch.setattr(investigate, "check_certificate",
                        lambda *a: (_ for _ in ()).throw(AssertionError("cert checked")))
    checks = {c["step"]: c for c in investigate.investigate("https://blocked.pages.dev/")}

    assert checks[4]["status"] == "warn" and checks[4].get("blocked")
    assert "::1" in checks[4]["finding"] and "blocks the site through DNS" in checks[4]["finding"]
    assert checks[5]["status"] == "skipped" and "sinkholed" in checks[5]["finding"]
    assert "213.14.227.50" not in checks[5]["finding"]
    assert not any("/ip/" in url for url in looked_up)    # no IP owner lookup at all
    assert checks[7]["status"] == "skipped" and "blocked" in checks[7]["finding"]


def test_public_dns_answer_still_gets_an_owner(monkeypatch):
    monkeypatch.setattr(investigate, "_resolve", lambda host: ["64.225.33.18"])
    dns, ips = investigate.check_dns("example.com")
    assert dns["status"] == "ok" and not dns.get("blocked")
    monkeypatch.setattr(investigate, "_get",
                        lambda url, **kw: b'{"name": "DIGITALOCEAN", "country": "US"}')
    owner = investigate.check_ip_owner(ips, bool(dns.get("blocked")))
    assert "64.225.33.18 belongs to the network DIGITALOCEAN" in owner["finding"]
