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

"""Settings (.env), Google Safe Browsing, model loading and the Settings page."""

import io
import json
import os
import pickle
import sys

import pytest

from phishscan import settings


# ------------------------------------------------------------------ .env file
def test_env_file_round_trip():
    assert settings.init() is True
    assert settings.init() is False                      # never overwritten
    text = settings.ENV_PATH.read_text(encoding="utf-8")
    assert "GOOGLE_SAFE_BROWSING_API_KEY=" in text and "# " in text

    settings.set_value("GOOGLE_SAFE_BROWSING_API_KEY", "AIzaSyExampleKey123456")
    settings.set_value("PHISHSCAN_AI", "claude")
    assert settings.read()["GOOGLE_SAFE_BROWSING_API_KEY"] == "AIzaSyExampleKey123456"
    assert os.environ["PHISHSCAN_AI"] == "claude"        # used right away
    assert settings.ENV_PATH.read_text(encoding="utf-8").count("PHISHSCAN_AI=") == 1
    assert "# " in settings.ENV_PATH.read_text(encoding="utf-8")   # notes kept

    settings.unset("PHISHSCAN_AI")
    assert settings.read()["PHISHSCAN_AI"] == ""
    assert "PHISHSCAN_AI" not in os.environ


def test_env_file_parsing_and_precedence(monkeypatch):
    settings.ENV_PATH.write_text('# note\nexport OLLAMA_HOST="10.0.0.5:11434"\n'
                                 "PHISHSCAN_OLLAMA_MODEL='gemma4:12b'\nbad line\n",
                                 encoding="utf-8")
    assert settings.read() == {"OLLAMA_HOST": "10.0.0.5:11434",
                               "PHISHSCAN_OLLAMA_MODEL": "gemma4:12b"}
    monkeypatch.setenv("OLLAMA_HOST", "127.0.0.1:9999")
    settings.load()
    assert os.environ["OLLAMA_HOST"] == "127.0.0.1:9999"            # real env wins
    assert os.environ["PHISHSCAN_OLLAMA_MODEL"] == "gemma4:12b"
    assert settings.effective("OLLAMA_HOST") == ("127.0.0.1:9999", "environment variable")


def test_env_values_are_validated():
    for key, value in (("lower_case", "x"), ("PHISHSCAN_AI", "gpt"), ("OLLAMA_HOST", "a\nB=c")):
        with pytest.raises(settings.SettingsError):
            settings.set_value(key, value)


def test_keys_are_masked():
    assert settings.mask("AIzaSyExampleKey123456") == "AIzaSy...56"
    assert settings.mask("short") == "*****"
    assert settings.mask("") == ""


def test_config_command(capsys):
    from phishscan import cli
    assert cli.main(["config", "set", "google_safe_browsing_api_key", "AIzaSyExampleKey123456"]) == 0
    assert cli.main(["config"]) == 0
    out = capsys.readouterr().out
    assert "AIzaSy...56" in out and "AIzaSyExampleKey123456" not in out   # never printed
    assert cli.main(["config", "set", "PHISHSCAN_AI", "gpt"]) == 2
    assert cli.main(["config", "unset", "GOOGLE_SAFE_BROWSING_API_KEY"]) == 0
    assert settings.read()["GOOGLE_SAFE_BROWSING_API_KEY"] == ""


# ------------------------------------------------------- Google Safe Browsing
class _Response(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def _fake_google(monkeypatch, answer=None, error=None):
    import urllib.request
    seen = {}

    def urlopen(req, timeout=None):
        seen["url"], seen["body"] = req.full_url, json.loads(req.data)
        if error:
            raise urllib.error.HTTPError(req.full_url, error, "x", {}, io.BytesIO())
        return _Response(json.dumps(answer).encode())
    monkeypatch.setattr(urllib.request, "urlopen", urlopen)
    return seen


def test_safe_browsing(monkeypatch):
    from phishscan import investigate
    assert investigate.safe_browsing("https://a.example") == ("no key", None)

    monkeypatch.setenv("GOOGLE_SAFE_BROWSING_API_KEY", "KEY123")
    seen = _fake_google(monkeypatch, {"matches": [{"threatType": "SOCIAL_ENGINEERING"}]})
    assert investigate.safe_browsing("https://bad.example/login") == \
        ("listed", ["phishing / deceptive site"])
    assert "key=KEY123" in seen["url"]
    assert seen["body"]["threatInfo"]["threatEntries"] == [{"url": "https://bad.example/login"}]

    _fake_google(monkeypatch, {})
    assert investigate.safe_browsing("https://a.example") == ("clean", None)
    _fake_google(monkeypatch, error=400)
    status, message = investigate.safe_browsing("https://a.example")
    assert status == "error" and "rejected the API key" in message


def test_safe_browsing_hit_makes_it_phishing(monkeypatch):
    from phishscan import investigate
    monkeypatch.setenv("GOOGLE_SAFE_BROWSING_API_KEY", "KEY123")
    monkeypatch.setattr(investigate, "safe_browsing", lambda url: ("listed", ["malware"]))
    monkeypatch.setattr(investigate, "_blocklist", lambda name: set())
    check = investigate.check_blocklists("https://bad.example/")
    assert check["status"] == "bad" and "Google Safe Browsing" in check["finding"]
    assert investigate.summarize([check])[0] == "Phishing"


# ------------------------------------------------------------- model loading
def test_model_mismatch_gives_retrain_message(tmp_path):
    from phishscan import predict
    model_path, info_path = tmp_path / "model.pkl", tmp_path / "model.json"
    model_path.write_bytes(b"not a pickle")
    info_path.write_text(json.dumps({"sklearn_version": "0.1", "features": predict.FEATURE_NAMES}))
    with pytest.raises(predict.ModelNotFoundError, match="phishscan train"):
        predict.load_model(model_path, info_path)

    info_path.write_text(json.dumps({"features": ["something_else"]}))
    with pytest.raises(predict.ModelNotFoundError, match="different URL features"):
        predict.load_model(model_path, info_path)

    model_path.write_bytes(pickle.dumps({"a": "model"}))
    info_path.write_text("{}")
    assert predict.load_model(model_path, info_path) == {"a": "model"}


# ------------------------------------------------------------- Settings page
@pytest.fixture()
def client(monkeypatch):
    from phishscan import predict
    monkeypatch.setattr(predict, "load_model", lambda *a, **k: object())
    sys.modules.pop("phishscan.app", None)
    from phishscan import app as app_module
    app_module.app.config["TESTING"] = True
    yield app_module, app_module.app.test_client()
    sys.modules.pop("phishscan.app", None)


def test_settings_page_saves_and_masks(client):
    app_module, c = client
    page = c.get("/settings").get_data(as_text=True)
    assert "GOOGLE_SAFE_BROWSING_API_KEY" in page and app_module.SETTINGS_TOKEN in page

    r = c.post("/settings", data={"token": app_module.SETTINGS_TOKEN,
                                  "GOOGLE_SAFE_BROWSING_API_KEY": "AIzaSyExampleKey123456",
                                  "PHISHSCAN_AI": "claude"})
    assert r.status_code == 302
    assert settings.read()["GOOGLE_SAFE_BROWSING_API_KEY"] == "AIzaSyExampleKey123456"
    page = c.get("/settings").get_data(as_text=True)
    assert "AIzaSy...56" in page and "AIzaSyExampleKey123456" not in page

    # Leaving a key field empty keeps the saved key; the checkbox removes it.
    c.post("/settings", data={"token": app_module.SETTINGS_TOKEN, "PHISHSCAN_AI": "claude"})
    assert settings.read()["GOOGLE_SAFE_BROWSING_API_KEY"] == "AIzaSyExampleKey123456"
    c.post("/settings", data={"token": app_module.SETTINGS_TOKEN, "PHISHSCAN_AI": "claude",
                              "clear_GOOGLE_SAFE_BROWSING_API_KEY": "1"})
    assert settings.read()["GOOGLE_SAFE_BROWSING_API_KEY"] == ""


def test_settings_page_refuses_other_sites(client):
    app_module, c = client
    good = {"token": app_module.SETTINGS_TOKEN, "PHISHSCAN_AI": "claude"}
    assert c.post("/settings", data={"PHISHSCAN_AI": "claude"}).status_code == 403   # no token
    assert c.post("/settings", data=good,
                  headers={"Origin": "https://evil.example"}).status_code == 403     # CSRF
    assert c.get("/settings", headers={"Host": "evil.example"}).status_code == 403   # rebinding
    assert c.get("/", headers={"Host": "localhost:5000"}).status_code == 200
    assert "PHISHSCAN_AI" not in settings.read() or settings.read()["PHISHSCAN_AI"] != "claude"
