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
settings.py

PhishScan's settings and API keys live in one plain-text file, .env, in
the folder PhishScan is installed in:

    Windows:       C:\\Users\\<you>\\PhishScan\\.env
    Linux / macOS: ~/.phishscan/.env

Edit it with any text editor, with `phishscan config`, or on the website's
Settings page. Each line is NAME=value; lines starting with # are notes.

A real environment variable with the same name wins over the file, so
a CI system or a shell can still override a setting for one run.
The file is git-ignored and, on Linux/macOS, readable only by its owner.
"""

import os
import re
import sys
from collections import OrderedDict

from phishscan.config import PROJECT_ROOT

ENV_PATH = PROJECT_ROOT / ".env"
NAME = re.compile(r"^[A-Z][A-Z0-9_]{0,63}$")

# name: (description, secret?, allowed values or None)
KNOWN = OrderedDict([
    ("GOOGLE_SAFE_BROWSING_API_KEY", (
        "Google Safe Browsing API key - adds Google's list of dangerous sites to "
        "check 3. Free: see README, 'Google Safe Browsing key'.", True, None)),
    ("ANTHROPIC_API_KEY", (
        "Anthropic API key, for the Claude AI analysis (--ai claude). Not needed "
        "if you signed in with `ant auth login`.", True, None)),
    ("PHISHSCAN_AI", (
        "Default AI for the analysis: ollama (on this computer) or claude.", False,
        ("ollama", "claude"))),
    ("PHISHSCAN_OLLAMA_MODEL", (
        "Default Ollama model, e.g. gemma4:12b (see: phishscan models).", False, None)),
    ("OLLAMA_HOST", (
        "Where Ollama listens, if not the default 127.0.0.1:11434.", False, None)),
    ("PHISHSCAN_OFFLINE", (
        "1 = skip the online checks by default (DNS, IP owner, domain age, "
        "certificate, phishing lists).", False, ("0", "1"))),
])

TEMPLATE_HEADER = """\
# PhishScan settings and API keys.
# Edit this file, or use:  phishscan config set NAME VALUE
# or the Settings page of the website (phishscan, then "Settings").
# Lines starting with # are notes. Keep this file private: it holds your keys.
"""


class SettingsError(ValueError):
    """A setting name or value that can't be saved."""


def _parse_line(line: str):
    line = line.strip()
    if not line or line.startswith("#") or "=" not in line:
        return None
    key, _, value = line.partition("=")
    key = key.strip()
    if key.startswith("export "):
        key = key[7:].strip()
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        value = value[1:-1]
    return (key, value) if NAME.match(key) else None


def read(path=None) -> dict:
    """The NAME=value pairs in the .env file ({} if there is none)."""
    path = path or ENV_PATH
    try:
        lines = path.read_text(encoding="utf-8-sig").splitlines()
    except OSError:
        return {}
    values = {}
    for line in lines:
        parsed = _parse_line(line)
        if parsed:
            values[parsed[0]] = parsed[1]
    return values


def load(path=None) -> None:
    """Put the file's settings into os.environ (real environment variables win)."""
    for key, value in read(path).items():
        if value and key not in os.environ:
            os.environ[key] = value


def effective(key: str):
    """(value, where) of a setting: from the environment, the file, or unset."""
    file_value = read().get(key)
    env_value = os.environ.get(key)
    if env_value and env_value != file_value:
        return env_value, "environment variable"
    if file_value:
        return file_value, ".env file"
    return None, None


def mask(value: str) -> str:
    """Show a key without giving it away: 'AIzaSy...k3'."""
    if not value:
        return ""
    if len(value) <= 8:
        return "*" * len(value)
    return f"{value[:6]}...{value[-2:]}"


def _validate(key: str, value: str) -> str:
    if not NAME.match(key):
        raise SettingsError(f"'{key}' isn't a valid name: use CAPITAL_LETTERS, digits and _.")
    value = value.strip()
    if any(c in value for c in "\r\n\0"):
        raise SettingsError("A value must be on one line.")
    allowed = KNOWN.get(key, (None, None, None))[2]
    if value and allowed and value not in allowed:
        raise SettingsError(f"{key} must be one of: {', '.join(allowed)}.")
    return value


def _write(values: dict, path) -> None:
    lines = path.read_text(encoding="utf-8-sig").splitlines() if path.exists() else \
        TEMPLATE_HEADER.splitlines()
    seen, out = set(), []
    for line in lines:
        parsed = _parse_line(line)
        if parsed and parsed[0] in values:
            key = parsed[0]
            if key in seen:
                continue
            seen.add(key)
            if values[key] is not None:
                out.append(f"{key}={values[key]}")
            else:
                out.append(f"{key}=")
        else:
            out.append(line)
    for key, value in values.items():
        if key not in seen and value is not None:
            out.append(f"{key}={value}")
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text("\n".join(out).rstrip("\n") + "\n", encoding="utf-8")
    if os.name != "nt":
        os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def set_value(key: str, value: str, path=None) -> None:
    """Save NAME=value in the file and use it in this process right away."""
    path = path or ENV_PATH
    value = _validate(key, value)
    _write({key: value}, path)
    if value:
        os.environ[key] = value
    else:
        os.environ.pop(key, None)


def unset(key: str, path=None) -> None:
    set_value(key, "", path)


def init(path=None) -> bool:
    """Create the file with every known setting, empty and explained.
    Never touches an existing file. Returns True if it was created."""
    path = path or ENV_PATH
    if path.exists():
        return False
    lines = TEMPLATE_HEADER.splitlines()
    for key, (description, _, _) in KNOWN.items():
        lines += ["", f"# {description}", f"{key}="]
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    if os.name != "nt":
        os.chmod(path, 0o600)
    return True


def open_in_editor(path=None) -> None:
    """Open the file in the system's text editor."""
    import shutil
    import subprocess
    path = path or ENV_PATH
    init(path)
    if os.name == "nt":
        subprocess.Popen(["notepad.exe", str(path)])
    elif sys.platform == "darwin":
        subprocess.Popen(["open", "-t", str(path)])
    else:
        editor = os.environ.get("VISUAL") or os.environ.get("EDITOR") or \
            next((e for e in ("nano", "vi") if shutil.which(e)), None)
        if editor:
            subprocess.call([editor, str(path)])
        else:
            subprocess.Popen(["xdg-open", str(path)])
