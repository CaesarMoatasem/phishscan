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
    phishscan <url> [<url>...] check one or more URLs right in the terminal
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

COMMANDS = {"web", "train", "download", "compare", "help", "uninstall"}

USAGE = """\
PhishScan - phishing URL detection

Usage:
  phishscan                    start the website and open it in your browser
  phishscan <url> [<url> ...]  check URLs right here in the terminal
  phishscan train              train the model (needed once, takes a few minutes)
  phishscan download           download the training datasets into data/
  phishscan compare            compare RandomForest / XGBoost / LightGBM / SVM
  phishscan help               show this help
  phishscan uninstall          remove PhishScan from this computer

Options for the website:
  --port N        port to use (default 5000)
  --no-browser    don't open the browser automatically

Examples:
  phishscan https://www.google.com
  phishscan "http://paypal-secure-login.verify-account.com/update"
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
def cmd_check(urls: list) -> int:
    from phishscan.predict import ModelNotFoundError, load_model, predict_url

    print(_c("Loading model...", "2"), flush=True)
    try:
        model = load_model()
    except ModelNotFoundError as e:
        print(_c(str(e), "31"), file=sys.stderr)
        return 2

    found_phishing = False
    for url in urls:
        r = predict_url(model, url)
        print()
        print(f"  URL:        {r['url']}")
        if r["is_legit"]:
            print(f"  Verdict:    {_c('LEGITIMATE', '1;32')}  ({r['confidence']}% confidence)")
        else:
            found_phishing = True
            print(f"  Verdict:    {_c('PHISHING', '1;31')}  ({r['confidence']}% confidence)")
        if r["red_flags"]:
            print("  Red flags:")
            for flag in r["red_flags"]:
                print(f"    {_c('!', '33')} {flag}")
        else:
            print("  Red flags:  none")
    print()
    return 1 if found_phishing else 0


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

    # First word is a command -> run it; otherwise treat the words as URLs.
    if argv and argv[0] in COMMANDS:
        command, rest = argv[0], argv[1:]
    elif argv and not argv[0].startswith("-"):
        return cmd_check(argv)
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
        "uninstall": cmd_uninstall,
    }[command]()


if __name__ == "__main__":
    sys.exit(main())
