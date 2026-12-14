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
                               with a live Claude analysis, and save a PDF +
                               JSON report to reports/pdf and reports/json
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
import threading
import webbrowser

from phishscan import __version__

COMMANDS = {"web", "train", "download", "compare", "help", "uninstall", "reports"}
CHECK_FLAGS = {"--no-ai", "--no-report"}

USAGE = """\
PhishScan - phishing URL detection

Usage:
  phishscan                    start the website and open it in your browser
  phishscan <url> [<url> ...]  check URLs here in the terminal, with a live
                               AI analysis, and save a PDF + JSON report
  phishscan reports            open the reports folder
  phishscan train              train the model (needed once, takes a few minutes)
  phishscan download           download the training datasets into data/
  phishscan compare            compare RandomForest / XGBoost / LightGBM / SVM
  phishscan help               show this help
  phishscan uninstall          remove PhishScan from this computer

Options when checking URLs:
  --no-ai         skip the Claude analysis (nothing is sent to the internet)
  --no-report     don't save the PDF / JSON report

Options for the website:
  --port N        port to use (default 5000)
  --no-browser    don't open the browser automatically

The AI analysis uses Claude. Set it up once with:  ant auth login
(or set the ANTHROPIC_API_KEY environment variable).

Examples:
  phishscan https://www.google.com
  phishscan "http://paypal-secure-login.verify-account.com/update" --no-ai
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


# --------------------------------------------------------------- commands
def print_result(r: dict) -> None:
    print()
    print(f"  URL:        {r['url']}")
    if r["is_legit"]:
        print(f"  Verdict:    {_c('LEGITIMATE', '1;32')}  ({r['confidence']}% confidence)")
    else:
        print(f"  Verdict:    {_c('PHISHING', '1;31')}  ({r['confidence']}% confidence)")
    if r["red_flags"]:
        print("  Red flags:")
        for flag in r["red_flags"]:
            print(f"    {_c('!', '33')} {flag}")
    else:
        print("  Red flags:  none")


def run_ai_live(results: list) -> dict:
    """Run the Claude analysis, printing its text as it streams in."""
    from phishscan.ai_analysis import analyze

    print()
    print(_c("  AI analysis (Claude, live):", "1;36"))
    print()
    state = {"line_start": True}

    def on_text(text):
        # Indent every line of the streamed text by two spaces.
        for ch in text:
            if state["line_start"] and ch != "\n":
                sys.stdout.write("  ")
            sys.stdout.write(ch)
            state["line_start"] = ch == "\n"
        sys.stdout.flush()

    ai = analyze(results, on_text=on_text)
    print()
    if "error" in ai:
        print(_c(f"  {ai['error']}", "33"))
    return ai


def cmd_check(urls: list, use_ai: bool = True, save: bool = True) -> int:
    from datetime import datetime

    from phishscan.predict import ModelNotFoundError, load_model, predict_url

    print(_c("Loading model...", "2"), flush=True)
    try:
        model = load_model()
    except ModelNotFoundError as e:
        print(_c(str(e), "31"), file=sys.stderr)
        return 2

    scanned_at = datetime.now()
    results = [predict_url(model, url) for url in urls]
    for r in results:
        print_result(r)

    ai = run_ai_live(results) if use_ai else None

    if save:
        from phishscan.report import build_report, save_report
        json_path, pdf_path = save_report(build_report(results, ai, scanned_at))
        print()
        print(_c("  Report saved:", "1"))
        print(f"    PDF:   {pdf_path}")
        print(f"    JSON:  {json_path}")
    print()
    return 0 if all(r["is_legit"] for r in results) else 1


def cmd_web(port: int, open_browser: bool) -> int:
    print(_c("Loading model...", "2"), flush=True)
    from phishscan.app import app  # loads the model; exits if missing

    url = f"http://127.0.0.1:{port}"
    print(f"\n  PhishScan is running at {_c(url, '1;36')}")
    print("  Press Ctrl+C to stop.\n")
    if open_browser:
        threading.Timer(1.0, webbrowser.open, args=[url]).start()
    app.run(host="127.0.0.1", port=port, debug=False)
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
    return 0


def cmd_uninstall() -> int:
    # The PowerShell `phishscan` function handles "uninstall" itself, since
    # the folder can't be deleted while Python runs from it. We only get
    # here via `python -m phishscan uninstall`.
    from phishscan.config import PROJECT_ROOT
    script = PROJECT_ROOT / "uninstall.ps1"
    print("To uninstall PhishScan, run this in PowerShell (not from Python):\n")
    print(f'    & "{script}"\n')
    print("or simply:  phishscan uninstall")
    return 2


# ------------------------------------------------------------------- main
def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)

    if argv and argv[0] in ("-h", "--help", "help"):
        print(USAGE)
        return 0
    if argv and argv[0] in ("-V", "--version", "version"):
        print(f"phishscan {__version__}")
        return 0

    # First word is a command -> run it; otherwise any non-option words are
    # URLs to check; with no words at all, start the website.
    words = [a for a in argv if not a.startswith("-")]
    web_options = any(a in ("--port", "--no-browser") or a.startswith("--port=") for a in argv)
    if argv and argv[0] in COMMANDS:
        command, rest = argv[0], argv[1:]
    elif words and not web_options:
        unknown = [a for a in argv if a.startswith("-") and a not in CHECK_FLAGS]
        if unknown:
            print(f"Unknown option(s): {' '.join(unknown)}\n", file=sys.stderr)
            print(USAGE)
            return 2
        return cmd_check(words, use_ai="--no-ai" not in argv, save="--no-report" not in argv)
    else:
        command, rest = "web", argv

    if command == "web":
        parser = argparse.ArgumentParser(prog="phishscan", add_help=False)
        parser.add_argument("--port", type=int, default=5000)
        parser.add_argument("--no-browser", action="store_true")
        args, unknown = parser.parse_known_args(rest)
        if unknown:
            print(f"Unknown option(s): {' '.join(unknown)}\n", file=sys.stderr)
            print(USAGE)
            return 2
        return cmd_web(args.port, not args.no_browser)

    return {
        "train": cmd_train,
        "download": cmd_download,
        "compare": cmd_compare,
        "reports": cmd_reports,
        "uninstall": cmd_uninstall,
    }[command]()


if __name__ == "__main__":
    sys.exit(main())
