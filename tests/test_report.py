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

import json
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


def test_analyze_never_raises_without_credentials(monkeypatch):
    for var in ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_PROFILE"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("ANTHROPIC_CONFIG_DIR", "Z:/does-not-exist")
    monkeypatch.setenv("ANTHROPIC_BASE_URL", "http://127.0.0.1:9")  # nothing listens here
    result = ai_analysis.analyze(RESULTS)
    assert set(result) == {"error"}
