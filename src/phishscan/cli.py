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
cli.py

The `phishscan` command.

    phishscan                  start the website and open it in the browser
    phishscan <url> [<url>...] check one or more URLs right in the terminal,
                               with a live AI analysis (Ollama or Claude),
                               and save a PDF + JSON report to reports/pdf
                               and reports/json (--json: results as JSON)
    phishscan doctor           check that everything is installed and works
    phishscan models           list the AI models you can choose from
    phishscan config           show / change settings and API keys (.env)
    phishscan reports          open the reports folder
    phishscan train            train the model (models/model.pkl)
    phishscan download         download the training datasets into data/
    phishscan compare          compare RandomForest / XGBoost / LightGBM / SVM
    phishscan help             show this help
    phishscan uninstall        remove PhishScan from this computer

Exit codes when checking URLs: 0 = all legitimate, 1 = phishing found,
2 = error (for example, the model has not been trained yet).
"""

import argparse
import os
import sys
import textwrap
import threading
import webbrowser

from phishscan import __version__

COMMANDS = {"web", "train", "download", "compare", "help", "uninstall", "reports", "models",
            "config", "doctor", "version"}

REPO_URL = "https://github.com/CaesarMoatasem/phishscan"


def usage_text() -> str:
    h = lambda text: _c(text, "1")          # noqa: E731 - headings
    d = lambda text: _c(text, "2")          # noqa: E731 - quiet notes
    return f"""\
{h(f"PhishScan {__version__}")} - check links for phishing

{h("Usage")}
  phishscan <url> [<url> ...]   check links here in the terminal
  phishscan                     open the website (http://127.0.0.1:5000)

{h("Commands")}
  doctor        check that everything is installed and working
  config        show your settings and API keys
                  config set NAME VALUE | config unset NAME | config edit | config path
  models        list the AI models you can use
  reports       open the folder with your PDF and JSON reports
  download      download the training data again
  train         train the model again (about 2 minutes)
  compare       compare RandomForest / XGBoost / LightGBM / SVM
  uninstall     remove PhishScan from this computer
  help          show this help

{h("Options for checking links")}
  --no-ai               skip the AI explanation (much faster)
  --ai ollama|claude    which AI explains the result {d("(default: ollama, on this computer)")}
  --model NAME          which AI model, e.g. gemma4:12b {d("(see: phishscan models)")}
  --offline             skip the online checks {d("(DNS, owner, age, certificate, lists)")}
  --no-report           don't save a PDF and JSON report
  --json                print the results as JSON, for scripts {d("(no AI, no report)")}

{h("Options for the website")}
  --port N              port to use {d("(default 5000)")}
  --no-browser          don't open the browser

{h("Examples")}
  phishscan https://github.com/login
  phishscan https://example.com/login --no-ai
  phishscan https://a.example https://b.example --json > results.json

{h("Exit codes")}  0 = all links legitimate, 1 = phishing found, 2 = error
{d(f"Settings: phishscan config   Help and docs: {REPO_URL}")}
"""


# ----------------------------------------------------------------- colors
def _supports_color() -> bool:
    if os.environ.get("NO_COLOR") or not sys.stdout.isatty():
        return False
    if os.name == "nt":
        os.system("")  # turns on ANSI color support in the Windows console
    return True


_COLOR = _supports_color()


def _c(text: str, code: str) -> str:
    return f"\033[{code}m{text}\033[0m" if _COLOR else text


def _unicode() -> bool:
    return (getattr(sys.stdout, "encoding", "") or "").lower().replace("-", "") == "utf8"


if _unicode():
    OK, BAD, WARN, INFO, SKIP = "✓", "✗", "!", "i", "–"
else:
    OK, BAD, WARN, INFO, SKIP = "ok", "X", "!", "i", "-"


def _status(text: str) -> None:
    """A temporary progress line on the terminal (stderr), erased later."""
    if sys.stderr.isatty():
        sys.stderr.write("\r\033[K" + _c(text, "2"))
        sys.stderr.flush()


def _status_clear() -> None:
    if sys.stderr.isatty():
        sys.stderr.write("\r\033[K")
        sys.stderr.flush()


# --------------------------------------------------------------- commands
CHECK_MARKS = {"ok": (OK, "32"), "info": (INFO, "36"), "warn": (WARN, "33"),
               "bad": (BAD, "1;31"), "skipped": (SKIP, "2")}


def print_result(r: dict) -> None:
    print()
    print(f"  URL:        {r['url']}")
    how = r.get("label") or f"{r['confidence']}% confidence"
    if r["is_legit"]:
        print(f"  Verdict:    {_c('LEGITIMATE', '1;32')}  ({how})")
    else:
        print(f"  Verdict:    {_c('PHISHING', '1;31')}  ({how})")
    if r.get("decided_by"):
        print(_c(f"              decided by the checks: {r['decided_by']} "
                 f"(the model alone said {r['model_verdict']}, {r['model_confidence']}%)", "33"))
    checks = r.get("checks")
    if checks:
        print("  Checks:")
        for c in checks:
            mark, color = CHECK_MARKS[c["status"]]
            print(f"    {c['step']}. {_c(mark.ljust(2), color)} {_c(c['name'], '1')}")
            for line in textwrap.wrap(c["finding"], 66):
                print(f"         {line}")
    elif r["red_flags"]:
        print("  Red flags:")
        for flag in r["red_flags"]:
            print(f"    {_c(WARN, '33')} {flag}")
    else:
        print("  Red flags:  none")


def run_ai_live(results: list, provider: str = None, model: str = None) -> dict:
    """Run the AI analysis, printing its text as it streams in."""
    from phishscan.ai_analysis import AIUnavailable, analyze, resolve

    print()
    try:
        provider, model = resolve(provider, model)
    except AIUnavailable as e:
        print(_c(f"  AI analysis unavailable: {e}", "33"))
        return {"error": f"AI analysis unavailable: {e}"}

    where = "Ollama, on this computer" if provider == "ollama" else "Anthropic Claude API"
    print(_c(f"  AI analysis by {model} ({where}), live:", "1;36"))
    if provider == "ollama":
        print(_c("  (the first run can take a few minutes while Ollama loads the model)", "2"))
    print(flush=True)
    state = {"line_start": True}

    def on_text(text):
        # Indent every line of the streamed text by two spaces.
        for ch in text:
            if state["line_start"] and ch != "\n":
                sys.stdout.write("  ")
            sys.stdout.write(ch)
            state["line_start"] = ch == "\n"
        sys.stdout.flush()

    ai = analyze(results, on_text=on_text, provider=provider, model=model)
    print()
    if "error" in ai:
        print(_c(f"  {ai['error']}", "33"))
    return ai


def _how(r: dict) -> str:
    return r.get("label") or f"{r['confidence']}% confidence"


def print_summary(results: list) -> None:
    """One line per URL, after several URLs were checked."""
    phishing = sum(1 for r in results if not r["is_legit"])
    print()
    print(_c("  Summary", "1"))
    for r in results:
        mark, verdict = ((_c(OK, "32"), _c("LEGITIMATE", "1;32")) if r["is_legit"]
                         else (_c(BAD, "1;31"), _c("PHISHING  ", "1;31")))
        print(f"    {mark} {verdict}  {_how(r):<24}  {r['url']}")
    print(f"  {len(results)} links checked: "
          + (_c(f"{phishing} phishing", "1;31") if phishing else "0 phishing")
          + f", {len(results) - phishing} legitimate.")


def _json_result(r: dict) -> dict:
    keys = ("url", "verdict", "is_legit", "confidence", "label", "decided_by",
            "model_verdict", "model_confidence", "red_flags", "checks")
    return {k: r.get(k) for k in keys}


def cmd_check(urls: list, use_ai: bool = True, save: bool = True,
              provider: str = None, model: str = None, online: bool = True,
              as_json: bool = False) -> int:
    import json
    from datetime import datetime

    from phishscan.predict import ModelNotFoundError, load_model, scan_url

    _status("Loading the model...")
    try:
        classifier = load_model()
    except ModelNotFoundError as e:
        _status_clear()
        print(_c(str(e), "31"), file=sys.stderr)
        return 2

    scanned_at = datetime.now()
    results = []
    for i, url in enumerate(urls, 1):
        counter = f" {i}/{len(urls)}" if len(urls) > 1 else ""
        _status(f"Checking{counter}: {url}" + ("  (model, then 7 checks online)" if online
                                               else "  (offline)"))
        results.append(scan_url(classifier, url, online=online))
        _status_clear()
        if not as_json:
            print_result(results[-1])

    if as_json:
        print(json.dumps([_json_result(r) for r in results], indent=2, ensure_ascii=False))
        return 0 if all(r["is_legit"] for r in results) else 1

    if len(results) > 1:
        print_summary(results)

    ai = run_ai_live(results, provider, model) if use_ai else None

    if save:
        from phishscan.report import build_report, save_report
        json_path, pdf_path = save_report(build_report(results, ai, scanned_at))
        print()
        print(_c("  Report saved:", "1"))
        print(f"    PDF:   {pdf_path}")
        print(f"    JSON:  {json_path}")
    print()
    return 0 if all(r["is_legit"] for r in results) else 1


def cmd_models() -> int:
    from phishscan.ai_analysis import (CLAUDE_MODEL, AIUnavailable, default_ollama_model,
                                       default_provider, ollama_models)

    print(f"Default AI: {default_provider()}\n")
    print("Ollama (runs on this computer):")
    try:
        installed = ollama_models()
    except AIUnavailable as e:
        print(f"  {e}")
    else:
        if not installed:
            print("  No models yet. Install one, for example:  ollama pull gemma3")
        default = default_ollama_model(installed)
        for name in installed:
            mark = _c("  (default)", "32") if name == default else ""
            print(f"  {name}{mark}")
    print("\nClaude (Anthropic API, needs `ant auth login` or ANTHROPIC_API_KEY):")
    print(f"  {CLAUDE_MODEL}  (default; any Claude model id works with --model)")
    print("\nPick a model for one scan:   phishscan <url> --model gemma4:12b")
    print("Use Claude for one scan:     phishscan <url> --ai claude")
    print("Change the defaults for good:")
    print("  phishscan config set PHISHSCAN_OLLAMA_MODEL gemma4:12b")
    print("  phishscan config set PHISHSCAN_AI claude")
    print("More models: https://ollama.com/library  (install with: ollama pull NAME)")
    return 0


def cmd_web(port: int, open_browser: bool, use_ai: bool = True,
            provider: str = None, model: str = None, online: bool = True) -> int:
    print(_c("Loading model...", "2"), flush=True)
    from phishscan.app import app  # loads the model; exits if missing

    app.config["AI_DEFAULT"] = "off" if not use_ai else f"{provider or ''}:{model or ''}"
    app.config["ONLINE_CHECKS"] = online
    url = f"http://127.0.0.1:{port}"
    print(f"\n  PhishScan is running at {_c(url, '1;36')}")
    print("  Press Ctrl+C to stop.\n")
    if open_browser:
        threading.Timer(1.0, webbrowser.open, args=[url]).start()
    app.run(host="127.0.0.1", port=port, debug=False, threaded=True)
    return 0


def cmd_train() -> int:
    from phishscan.train_model import main
    main()
    return 0


def cmd_download() -> int:
    from phishscan.download_dataset import main
    main()
    return 0


def cmd_compare() -> int:
    from phishscan.compare_models import main
    main()
    return 0


def cmd_reports() -> int:
    from phishscan.config import JSON_DIR, PDF_DIR, REPORTS_DIR
    for d in (PDF_DIR, JSON_DIR):
        d.mkdir(parents=True, exist_ok=True)
    print(f"Reports folder: {REPORTS_DIR}")
    if hasattr(os, "startfile"):
        os.startfile(REPORTS_DIR)  # opens it in File Explorer on Windows
    else:
        import shutil
        import subprocess
        opener = shutil.which("xdg-open") or shutil.which("open")  # Linux / macOS
        if opener:
            subprocess.Popen([opener, str(REPORTS_DIR)],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return 0


def cmd_uninstall() -> int:
    # The `phishscan` command (PowerShell function on Windows, launcher
    # script on Linux) handles "uninstall" itself, since the folder can't
    # be in use while it's deleted. We only get here via
    # `python -m phishscan uninstall`.
    from phishscan.config import PROJECT_ROOT
    if os.name == "nt":
        print("To uninstall PhishScan, run this in PowerShell (not from Python):\n")
        print(f'    & "{PROJECT_ROOT / "uninstall.ps1"}"\n')
    else:
        print("To uninstall PhishScan, run this in a terminal (not from Python):\n")
        print(f'    bash "{PROJECT_ROOT / "uninstall.sh"}"\n')
    print("or simply:  phishscan uninstall")
    return 2


# ------------------------------------------------------------------- main
class _Parser(argparse.ArgumentParser):
    def error(self, message):
        print(_c(f"phishscan: {message}", "31"), file=sys.stderr)
        print("Run 'phishscan help' to see the commands and options.", file=sys.stderr)
        raise SystemExit(2)


def _parser() -> argparse.ArgumentParser:
    p = _Parser(prog="phishscan", add_help=False, allow_abbrev=False)
    p.add_argument("urls", nargs="*")
    p.add_argument("--ai", choices=("ollama", "claude"))
    p.add_argument("--model")
    p.add_argument("--no-ai", action="store_true")
    p.add_argument("--offline", action="store_true")
    p.add_argument("--no-report", action="store_true")
    p.add_argument("--json", action="store_true")
    p.add_argument("--port", type=int, default=5000)
    p.add_argument("--no-browser", action="store_true")
    return p


def blocked_by_windows(err: BaseException) -> bool:
    """True if Windows Smart App Control (Application Control) blocked a file."""
    return "Application Control policy" in str(err)


def blocked_message(err: BaseException) -> str:
    import re
    m = re.search(r"while importing (\w+)", str(err))
    what = f" ({m.group(1)})" if m else ""
    return (
        f"PhishScan couldn't start: Windows Smart App Control blocked one of its\n"
        f"library files{what}.\n\n"
        "This usually happens just after the computer starts, before Windows\n"
        "can check the file online. Nothing is wrong with PhishScan.\n"
        "  - Make sure you're connected to the internet, wait a minute,\n"
        "    then run the same command again.\n"
        "  - If it keeps happening, Smart App Control can be turned off in\n"
        "    Windows Security > App & browser control > Smart App Control.\n"
        "    (Turning it back on later requires resetting Windows.)"
    )


def main(argv=None) -> int:
    try:
        return _main(argv)
    except ImportError as e:
        if not blocked_by_windows(e):
            raise
        print(_c(blocked_message(e), "33"), file=sys.stderr)
        return 2


def cmd_config(args: list) -> int:
    from phishscan import settings

    if not args or args[0] in ("show", "list"):
        settings.init()
        print(f"Settings file: {settings.ENV_PATH}\n")
        for key, (description, secret, _) in settings.KNOWN.items():
            value, where = settings.effective(key)
            shown = (settings.mask(value) if secret else value) if value else _c("(not set)", "2")
            note = _c(f"  [from the {where}]", "2") if where == "environment variable" else ""
            print(f"  {_c(key, '1')} = {shown}{note}")
            for line in textwrap.wrap(description, 70):
                print(f"      {_c(line, '2')}")
        extra = sorted(set(settings.read()) - set(settings.KNOWN))
        for key in extra:
            print(f"  {_c(key, '1')} = {settings.mask(settings.read()[key])}")
        print("\nChange:  phishscan config set NAME VALUE   |   phishscan config edit")
        return 0
    if args[0] == "path":
        print(settings.ENV_PATH)
        return 0
    if args[0] == "get" and len(args) == 2:
        value, _ = settings.effective(args[1].upper())
        if value is None:
            return 1
        print(value)
        return 0
    if args[0] == "edit":
        settings.open_in_editor()
        print(f"Opened {settings.ENV_PATH}")
        return 0
    if args[0] == "init":
        print(("Created " if settings.init() else "Already exists: ") + str(settings.ENV_PATH))
        return 0
    if args[0] in ("set", "unset") and len(args) >= 2:
        key = args[1].upper()
        try:
            if args[0] == "set":
                if len(args) < 3:
                    print("Usage: phishscan config set NAME VALUE", file=sys.stderr)
                    return 2
                settings.set_value(key, " ".join(args[2:]))
                print(f"Saved {key} in {settings.ENV_PATH}")
            else:
                settings.unset(key)
                print(f"Removed {key} from {settings.ENV_PATH}")
        except settings.SettingsError as e:
            print(_c(str(e), "31"), file=sys.stderr)
            return 2
        if key in os.environ and settings.read().get(key) != os.environ.get(key):
            print(_c(f"Note: an environment variable {key} is also set and wins over the file.",
                     "33"))
        return 0
    print("Usage: phishscan config [show | get NAME | set NAME VALUE | unset NAME | edit | path]",
          file=sys.stderr)
    return 2


def _looks_like_command(word: str) -> bool:
    """A bare word such as 'docter' is a mistyped command, not a link:
    links have a dot, a slash or a colon (example.com, http://...)."""
    return word not in COMMANDS and not any(ch in word for ch in "./:")


def _main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    from phishscan import settings
    settings.load()

    if argv and argv[0] in ("-h", "--help", "help"):
        print(usage_text())
        return 0
    if argv and argv[0] in ("-V", "--version", "version"):
        print(f"phishscan {__version__}")
        from phishscan.predict import model_info
        info = model_info()
        if info:
            m = info.get("metrics", {})
            print(f"model: {info.get('model')} trained {info.get('trained_at', '?')[:10]} "
                  f"with scikit-learn {info.get('sklearn_version')}, "
                  f"accuracy {m.get('accuracy', '?')} on unseen websites")
        return 0

    # A first word that is a command runs it.
    if argv and argv[0] == "config":
        return cmd_config(argv[1:])
    if argv and argv[0] == "doctor":
        from phishscan.doctor import run as doctor
        return doctor(color=_c, marks=(OK, BAD, WARN))
    if argv and not argv[0].startswith("-") and _looks_like_command(argv[0]):
        import difflib
        close = difflib.get_close_matches(argv[0], sorted(COMMANDS - {"web"}), n=1)
        hint = f" Did you mean 'phishscan {close[0]}'?" if close else ""
        print(_c(f"phishscan: unknown command '{argv[0]}'.{hint}", "31"), file=sys.stderr)
        print("Run 'phishscan help' to see the commands. To check a link, give the "
              "whole address, e.g. phishscan https://example.com", file=sys.stderr)
        return 2
    if argv and argv[0] in COMMANDS and argv[0] != "web":
        return {
            "train": cmd_train,
            "download": cmd_download,
            "compare": cmd_compare,
            "models": cmd_models,
            "reports": cmd_reports,
            "uninstall": cmd_uninstall,
        }[argv[0]]()
    if argv and argv[0] == "web":
        argv = argv[1:]

    # Otherwise: URLs -> check them here; no URLs -> start the website.
    try:
        args = _parser().parse_args(argv)
    except SystemExit as e:
        return int(e.code or 0)

    online = not (args.offline or os.environ.get("PHISHSCAN_OFFLINE", "").strip() == "1")
    if args.json and not args.urls:
        print("--json is for checking links: phishscan <url> ... --json", file=sys.stderr)
        return 2
    if args.urls:
        if args.port != 5000 or args.no_browser:
            print("--port and --no-browser are for the website; leave out the URLs "
                  "to start it.", file=sys.stderr)
            return 2
        if args.json:
            return cmd_check(args.urls, use_ai=False, save=False, online=online, as_json=True)
        return cmd_check(args.urls, use_ai=not args.no_ai, save=not args.no_report,
                         provider=args.ai, model=args.model, online=online)
    return cmd_web(args.port, not args.no_browser, use_ai=not args.no_ai,
                   provider=args.ai, model=args.model, online=online)


if __name__ == "__main__":
    sys.exit(main())
