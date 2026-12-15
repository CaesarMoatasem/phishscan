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

"""Scan reports are saved as a matching PDF + JSON pair."""

import io
import json
import urllib.error
from datetime import datetime

from phishscan import ai_analysis
from phishscan.report import build_report, save_report

RESULTS = [
    {
        "url": "http://paypal-secure-login.verify-account.com/update",
        "verdict": "Phishing",
        "is_legit": False,
        "confidence": 97.5,
        "red_flags": ["Brand name outside the main domain", "Many hyphens"],
        "features": {"url_length": 52.0, "num_hyphens": 2.0, "entropy": 4.1},
    },
    {
        "url": "https://www.google.com",
        "verdict": "Legitimate",
        "is_legit": True,
        "confidence": 99.0,
        "red_flags": [],
        "features": {"url_length": 22.0, "num_hyphens": 0.0, "entropy": 3.2},
    },
]

AI = {
    "provider": "Anthropic Claude",
    "model": "claude-opus-5-5",
    "generated_at": "2026-12-15T14:30:15+02:00",
    "text": "OVERALL ASSESSMENT\nOne of two URLs is high risk — avoid it.\n\nRESULT 1\n- Risk: high",
}


def _save(tmp_path, ai=AI):
    report = build_report(RESULTS, ai, datetime(2026, 12, 15, 14, 30, 12))
    return save_report(report, json_dir=tmp_path / "json", pdf_dir=tmp_path / "pdf")


def test_saves_matching_pdf_and_json(tmp_path):
    json_path, pdf_path = _save(tmp_path)

    assert json_path.parent == tmp_path / "json"
    assert pdf_path.parent == tmp_path / "pdf"
    assert json_path.stem == pdf_path.stem == "scan_2026-12-15_143012"
    assert pdf_path.read_bytes().startswith(b"%PDF")

    data = json.loads(json_path.read_text(encoding="utf-8"))
    assert data["summary"] == {"total": 2, "phishing": 1, "legitimate": 1}
    assert data["generated_at"].startswith("2026-12-15T14:30:12")
    assert data["ai_analysis"]["model"] == "claude-opus-5-5"
    assert data["results"][0]["features"]["num_hyphens"] == 2.0


def test_same_second_does_not_overwrite(tmp_path):
    first, _ = _save(tmp_path)
    second, _ = _save(tmp_path)
    assert first != second
    assert first.exists() and second.exists()


def test_report_without_ai(tmp_path):
    json_path, pdf_path = _save(tmp_path, ai={"error": "AI analysis skipped: no credentials."})
    assert pdf_path.exists()
    assert "error" in json.loads(json_path.read_text(encoding="utf-8"))["ai_analysis"]


def test_claude_never_raises_without_credentials(monkeypatch):
    for var in ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_PROFILE"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("ANTHROPIC_CONFIG_DIR", "Z:/does-not-exist")
    monkeypatch.setenv("ANTHROPIC_BASE_URL", "http://127.0.0.1:9")  # nothing listens here
    result = ai_analysis.analyze(RESULTS, provider="claude")
    assert set(result) == {"error"}


def test_ollama_not_running_gives_clear_error(monkeypatch):
    monkeypatch.setenv("OLLAMA_HOST", "127.0.0.1:9")  # nothing listens here
    result = ai_analysis.analyze(RESULTS, provider="ollama")
    assert "Ollama isn't running" in result["error"]


def test_ollama_model_choice(monkeypatch):
    installed = ["gemma4:12b", "llama3.2:latest"]
    monkeypatch.setattr(ai_analysis, "ollama_models", lambda: installed)
    monkeypatch.delenv("PHISHSCAN_OLLAMA_MODEL", raising=False)
    monkeypatch.delenv("PHISHSCAN_AI", raising=False)

    assert ai_analysis.resolve() == ("ollama", "gemma4:12b")           # first installed
    assert ai_analysis.resolve(model="llama3.2") == ("ollama", "llama3.2:latest")
    monkeypatch.setenv("PHISHSCAN_OLLAMA_MODEL", "llama3.2:latest")
    assert ai_analysis.resolve() == ("ollama", "llama3.2:latest")      # user's default
    assert ai_analysis.resolve("claude") == ("claude", ai_analysis.CLAUDE_MODEL)

    try:
        ai_analysis.resolve(model="mistral")
        raise AssertionError("expected AIUnavailable")
    except ai_analysis.AIUnavailable as e:
        assert "ollama pull mistral" in str(e)


def test_plain_text_cleanup():
    raw = "<think>hmm</think>## OVERALL\n**Risk:** high\n* step one\n`code`"
    assert ai_analysis._plain(raw) == "OVERALL\nRisk: high\n- step one\ncode"


def test_cli_options_are_parsed(monkeypatch):
    from phishscan import cli
    seen = {}
    monkeypatch.setattr(cli, "cmd_check", lambda urls, **kw: seen.update(urls=urls, **kw) or 0)
    monkeypatch.setattr(cli, "cmd_web", lambda *a, **kw: seen.update(web=a, **kw) or 0)

    cli.main(["https://a.example", "--model", "gemma4:12b", "--ai", "ollama"])
    assert seen["urls"] == ["https://a.example"]  # the model name is not a URL
    assert (seen["provider"], seen["model"], seen["use_ai"]) == ("ollama", "gemma4:12b", True)

    seen.clear()
    cli.main(["--model", "gemma4:12b", "--no-browser"])
    assert seen["web"] == (5000, False) and seen["model"] == "gemma4:12b"

    assert cli.main(["https://a.example", "--ai", "gpt"]) == 2  # unknown provider


def test_windows_block_gives_short_message(monkeypatch, capsys):
    from phishscan import cli

    def blocked(*a, **kw):
        raise ImportError("DLL load failed while importing _datasets_pair: "
                          "An Application Control policy has blocked this file.")
    monkeypatch.setattr(cli, "cmd_web", blocked)

    assert cli.main([]) == 2
    err = capsys.readouterr().err
    assert "Smart App Control" in err and "_datasets_pair" in err
    assert "Traceback" not in err

    # Any other ImportError is a real bug and still raises.
    monkeypatch.setattr(cli, "cmd_web", lambda *a, **kw: (_ for _ in ()).throw(ImportError("no module x")))
    try:
        cli.main([])
        assert False, "should have raised"
    except ImportError:
        pass


def test_lookalike_domains():
    from phishscan import lookalike
    kind = lambda u: (lookalike.check(u) or {}).get("kind")
    assert kind("https://www.ydoutube.com") == "typo"
    assert kind("http://amaz0n.com/login") == "homoglyph"
    assert kind("rnicrosoft.com") == "homoglyph"
    assert kind("youtube.xyz") == "new ending"
    assert kind("http://paypal-secure-login.verify-account.com/update") == "brand"
    for real in ("https://www.youtube.com", "https://github.com/login", "google.de",
                 "https://en.wikipedia.org/wiki/Phishing", "http://192.168.1.1/"):
        assert lookalike.check(real) is None, real


def test_http_vs_https_check():
    from phishscan.investigate import check_scheme
    assert check_scheme("https://example.com")["status"] == "ok"
    assert check_scheme("http://example.com/news")["status"] == "warn"
    assert check_scheme("http://example.com/login")["status"] == "bad"
    assert check_scheme("example.com")["status"] == "info"


def test_checks_overrule_model_for_lookalike(monkeypatch):
    from phishscan import predict
    monkeypatch.setattr(predict, "predict_url", lambda m, u: {
        "url": u, "verdict": "Legitimate", "is_legit": True, "confidence": 92.7,
        "red_flags": [], "features": {}})
    r = predict.scan_url(None, "https://www.ydoutube.com", online=False)
    assert r["verdict"] == "Phishing" and not r["is_legit"]
    assert r["model_verdict"] == "Legitimate" and r["decided_by"] == "imitates a famous website"
    assert [c["step"] for c in r["checks"]] == [1, 2, 3, 4, 5, 6, 7]
    assert all(c["status"] == "skipped" for c in r["checks"][2:])  # offline


def test_disguised_brand_inside_domain():
    from phishscan import lookalike
    hit = lookalike.check("http://amaz0n-account-update.com/signin")
    assert hit and hit["kind"] == "homoglyph" and hit["of"] == "amazon.com"


def test_trusted_sites_and_user_content():
    from phishscan import lookalike
    assert lookalike.trusted_site("https://github.com/login")[0] == "github.com"
    assert lookalike.trusted_site("https://accounts.google.com/signin")[0] == "google.com"
    for not_trusted in ("https://docs.google.com/forms/d/x", "https://evil.github.io/paypal",
                        "https://bit.ly/abc", "https://google.com@evil.com/",
                        "https://paypal.com.evil.net/", "https://university.edu/login"):
        assert lookalike.trusted_site(not_trusted) is None, not_trusted
    assert lookalike.hosts_user_content("https://sites.google.com/view/paypal")


def test_trusted_site_overrules_model(monkeypatch):
    from phishscan import predict
    monkeypatch.setattr(predict, "predict_url", lambda m, u: {
        "url": u, "verdict": "Phishing", "is_legit": False, "confidence": 76.6,
        "red_flags": [], "features": {}})
    r = predict.scan_url(None, "https://github.com/login", online=False)
    assert r["verdict"] == "Legitimate" and r["is_legit"]
    assert r["model_verdict"] == "Phishing" and "most popular" in r["decided_by"]


def test_checks_show_a_label_instead_of_a_percentage(monkeypatch):
    from phishscan import predict
    monkeypatch.setattr(predict, "predict_url", lambda m, u: {
        "url": u, "verdict": "Legitimate", "is_legit": True, "confidence": 97.1,
        "red_flags": [], "features": {}})
    r = predict.scan_url(None, "https://github.com/login", online=False)
    # The checks agree with the model: the label still says why it's safe.
    assert r["label"] == "Trusted site" and r["confidence"] is None
    assert r["decided_by"] is None and r["model_confidence"] == 97.1
    assert predict.confidence_text(r) == "Trusted site"

    r = predict.scan_url(None, "https://www.ydoutube.com", online=False)
    assert r["label"] == "Imitates a famous site" and r["verdict"] == "Phishing"

    r = predict.scan_url(None, "https://quiet-bakery-shop.net/menu", online=False)
    assert r["label"] is None and predict.confidence_text(r) == "97.1% confidence"

    report = build_report([r])
    assert json.loads(json.dumps(report))["results"][0]["confidence"] == 97.1


def _http_error(code, body):
    return urllib.error.HTTPError("http://127.0.0.1:11434/api/chat", code, "Bad Request",
                                  {}, io.BytesIO(body))


def test_ollama_400_shows_the_reason(monkeypatch):
    # Every v1.1.0 report said only "HTTP Error 400: Bad Request".
    def request(path, body=None, timeout=5):
        if path == "/api/show":
            raise urllib.error.URLError("no show")
        raise _http_error(400, b'{"error":"\\"nomic-embed-text\\" does not support chat"}')
    monkeypatch.setattr(ai_analysis, "_ollama_request", request)
    monkeypatch.setattr(ai_analysis, "ollama_models", lambda: ["nomic-embed-text:latest"])
    result = ai_analysis.analyze(RESULTS, model="nomic-embed-text")
    assert "does not support chat" in result["error"]
    assert "HTTP 400" in result["error"] and "PHISHSCAN_OLLAMA_MODEL" in result["error"]


def test_default_ollama_model_skips_embedding_models(monkeypatch):
    caps = {"embeddinggemma:latest": ["embedding"], "gemma3:latest": ["completion", "vision"]}
    monkeypatch.setattr(ai_analysis, "ollama_models", lambda: sorted(caps))
    monkeypatch.setattr(ai_analysis, "_ollama_capabilities", lambda m: caps[m])
    assert ai_analysis.resolve() == ("ollama", "gemma3:latest")

    monkeypatch.setattr(ai_analysis, "ollama_models", lambda: ["embeddinggemma:latest"])
    try:
        ai_analysis.resolve()
        raise AssertionError("expected AIUnavailable")
    except ai_analysis.AIUnavailable as e:
        assert "embedding model" in str(e)


def test_ollama_think_error_is_retried_without_think(monkeypatch):
    sent = []

    class Reply(io.BytesIO):
        def __enter__(self):
            return self

    def request(path, body=None, timeout=5):
        if path == "/api/show":
            return Reply(b'{"capabilities": ["completion", "thinking"]}')
        sent.append(dict(body))
        if "think" in body:
            raise _http_error(400, b'{"error":"invalid think value: false"}')
        return Reply(b'{"message": {"content": "VERDICT: DANGEROUS"}, "done": true}\n')
    monkeypatch.setattr(ai_analysis, "_ollama_request", request)
    monkeypatch.setattr(ai_analysis, "ollama_models", lambda: ["gpt-oss:20b"])
    result = ai_analysis.analyze(RESULTS)
    assert result["text"] == "VERDICT: DANGEROUS"
    assert "think" in sent[0] and "think" not in sent[1]
