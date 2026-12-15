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

"""The `phishscan` command: help, mistyped commands, JSON output, doctor."""

import json

import pytest

from phishscan import cli, doctor, predict, settings


def _fake_scan(model, url, online=True):
    legit = "github" in url
    return {"url": url, "verdict": "Legitimate" if legit else "Phishing", "is_legit": legit,
            "confidence": None if legit else 91.0, "label": "Trusted site" if legit else None,
            "decided_by": None, "model_verdict": "Legitimate" if legit else "Phishing",
            "model_confidence": 97.0 if legit else 91.0, "red_flags": [], "checks": []}


@pytest.fixture()
def fake_model(monkeypatch):
    monkeypatch.setattr(predict, "load_model", lambda *a, **k: object())
    monkeypatch.setattr(predict, "scan_url", _fake_scan)


def test_help_lists_every_command(capsys):
    assert cli.main(["help"]) == 0
    out = capsys.readouterr().out
    for command in ("doctor", "config", "models", "reports", "train", "uninstall", "--json"):
        assert command in out


def test_mistyped_command_gets_a_suggestion(capsys):
    assert cli.main(["docter"]) == 2
    assert "Did you mean 'phishscan doctor'" in capsys.readouterr().err


def test_json_output_for_scripts(fake_model, capsys):
    code = cli.main(["https://github.com/login", "https://paypal-verify.example/x", "--json"])
    data = json.loads(capsys.readouterr().out)          # nothing but JSON on stdout
    assert code == 1                                   # phishing found
    assert [r["verdict"] for r in data] == ["Legitimate", "Phishing"]
    assert data[0]["label"] == "Trusted site" and data[1]["confidence"] == 91.0


def test_summary_after_several_links(fake_model, capsys):
    assert cli.main(["https://github.com/login", "https://github.com/about",
                     "--no-ai", "--no-report"]) == 0
    out = capsys.readouterr().out
    assert "Summary" in out and "2 links checked: 0 phishing, 2 legitimate." in out


def test_one_link_has_no_summary(fake_model, capsys):
    cli.main(["https://github.com/login", "--no-ai", "--no-report"])
    assert "Summary" not in capsys.readouterr().out


def test_config_get(capsys):
    assert cli.main(["config", "get", "PHISHSCAN_AI"]) == 1       # not set
    settings.set_value("PHISHSCAN_AI", "claude")
    assert cli.main(["config", "get", "phishscan_ai"]) == 0
    assert capsys.readouterr().out.strip() == "claude"


def test_doctor_reports_problems_and_fixes(monkeypatch, capsys):
    good = lambda: (doctor.GOOD, "Model: trained", None)                    # noqa: E731
    broken = lambda: (doctor.BROKEN, "Model: not trained yet", "run: phishscan train")  # noqa: E731
    optional = lambda: (doctor.OPTIONAL, "Ollama: not installed", "install it")  # noqa: E731

    monkeypatch.setattr(doctor, "CHECKS", [good, optional])
    assert doctor.run() == 0
    assert "Everything needed works" in capsys.readouterr().out

    monkeypatch.setattr(doctor, "CHECKS", [broken, optional])
    assert doctor.run() == 1
    out = capsys.readouterr().out
    assert "1 problem(s) to fix" in out and "run: phishscan train" in out


def test_doctor_never_crashes(monkeypatch, capsys):
    def explodes():
        raise RuntimeError("boom")
    monkeypatch.setattr(doctor, "CHECKS", [explodes])
    assert doctor.run() == 1
    assert "boom" in capsys.readouterr().out


def test_doctor_google_key(monkeypatch):
    assert doctor._google_key()[0] == doctor.OPTIONAL
    settings.set_value("GOOGLE_SAFE_BROWSING_API_KEY", "AIzaSyExampleKey123456")
    assert doctor._google_key()[0] == doctor.GOOD
