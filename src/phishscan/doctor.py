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
doctor.py

`phishscan doctor`: checks that PhishScan is installed and working, and
says how to fix what isn't. Each check gives one line:

    ✓  works
    !  optional, or works with a limitation (with how to improve it)
    ✗  needed and broken (with how to fix it)

The exit code is 0 when nothing is broken, 1 otherwise.
"""

import os
import platform
import shutil
import socket
import textwrap

from phishscan import __version__, settings
from phishscan.config import (MODEL_PATH, PROJECT_ROOT, PUBLIC_SUFFIX_PATH,
                              SHARED_HOSTING_PATH, TOP_DOMAINS_PATH)

GOOD, OPTIONAL, BROKEN = "good", "optional", "broken"


def _model():
    if not MODEL_PATH.exists():
        return BROKEN, "Model: not trained yet", "run: phishscan train   (about 2 minutes)"
    from phishscan.predict import ModelNotFoundError, load_model, model_info
    try:
        load_model()
    except ModelNotFoundError as e:
        return BROKEN, "Model: can't be loaded", str(e).splitlines()[0]
    info = model_info() or {}
    accuracy = info.get("metrics", {}).get("accuracy")
    detail = f", accuracy {accuracy:.1%} on unseen websites" if accuracy else ""
    return GOOD, f"Model: trained {info.get('trained_at', '?')[:10]}{detail}", None


def _data():
    missing = [p.name for p in (TOP_DOMAINS_PATH, PUBLIC_SUFFIX_PATH, SHARED_HOSTING_PATH)
               if not p.exists()]
    if not missing:
        return GOOD, "Lists for the checks: famous sites, public suffixes, shared hosting", None
    return (BROKEN if TOP_DOMAINS_PATH.name in missing else OPTIONAL,
            f"Lists for the checks: missing {', '.join(missing)}",
            "run: phishscan download   (then: phishscan train)")


def _internet():
    try:
        socket.getaddrinfo("rdap.org", 443)
        return GOOD, "Internet: reachable (needed for the online checks)", None
    except OSError:
        return (OPTIONAL, "Internet: not reachable",
                "the online checks will be skipped; scans still work (--offline)")


def _google_key():
    value, where = settings.effective("GOOGLE_SAFE_BROWSING_API_KEY")
    if value:
        return GOOD, f"Google Safe Browsing key: set ({where})", None
    return (OPTIONAL, "Google Safe Browsing key: not set",
            "free, makes the phishing-list check stronger - see README, "
            "'Google Safe Browsing key'; then: phishscan config set "
            "GOOGLE_SAFE_BROWSING_API_KEY <key>")


def _ollama():
    from phishscan.ai_analysis import AIUnavailable, default_ollama_model, ollama_models
    try:
        models = ollama_models()
    except AIUnavailable:
        if shutil.which("ollama"):
            return (OPTIONAL, "Ollama: installed but not running",
                    "start the Ollama app, or run: ollama serve")
        return (OPTIONAL, "Ollama: not installed (AI explanations on this computer)",
                "install it from https://ollama.com/download, then: ollama pull gemma3")
    if not models:
        return OPTIONAL, "Ollama: running, but no model yet", "run: ollama pull gemma3"
    return (GOOD, f"Ollama: running, {len(models)} model(s), using "
                  f"{default_ollama_model(models)}", None)


def _claude():
    if os.environ.get("ANTHROPIC_API_KEY"):
        return GOOD, "Claude: ANTHROPIC_API_KEY is set (--ai claude)", None
    return (OPTIONAL, "Claude: no API key (optional)",
            "for --ai claude: ant auth login, or phishscan config set ANTHROPIC_API_KEY <key>")


CHECKS = [_model, _data, _internet, _google_key, _ollama, _claude]


def run(color=lambda text, code: text, marks=("ok", "X", "!")) -> int:
    ok_mark, bad_mark, warn_mark = marks
    style = {GOOD: (ok_mark, "32"), OPTIONAL: (warn_mark, "33"), BROKEN: (bad_mark, "1;31")}

    print(color(f"PhishScan {__version__} - doctor", "1"))
    print(f"  Installed in  {PROJECT_ROOT}")
    print(f"  Python        {platform.python_version()} ({platform.system()} {platform.machine()})")
    print(f"  Settings      {settings.ENV_PATH}"
          + ("" if settings.ENV_PATH.exists() else color("  (not created yet)", "2")))
    print()

    broken = 0
    for check in CHECKS:
        try:
            status, text, fix = check()
        except Exception as e:  # a doctor must never crash
            status, text, fix = BROKEN, f"{check.__name__.strip('_')}: check failed", str(e)
        mark, code = style[status]
        print(f"  {color(mark.ljust(2), code)} {text}")
        if fix:
            for line in textwrap.wrap(fix, 72):
                print(color(f"       {line}", "2"))
        broken += status == BROKEN

    print()
    if broken:
        print(color(f"{broken} problem(s) to fix (see above).", "1;31"))
        return 1
    print(color("Everything needed works.", "1;32")
          + " Lines with ! are optional extras.")
    return 0
