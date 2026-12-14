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
app.py

Flask web UI. Run with:  phishscan   (or: python -m phishscan.app)
The live website: http://127.0.0.1:5000

Routes:
    /                    scan form and verdict
    /report   (POST)     scan a URL, stream the AI analysis live (Ollama or
                         Claude, model picked in the page), then save
                         the PDF + JSON report; the last line of the stream
                         says where to download them
    /reports/<file>      download a saved report (PDF or JSON)
"""
import json
import queue
import re
import threading
import time
from datetime import datetime

from flask import Flask, Response, abort, render_template, request, send_from_directory

from phishscan.config import JSON_DIR, PDF_DIR
from phishscan.predict import ModelNotFoundError, load_model, scan_url

app = Flask(__name__)

try:
    model = load_model()
except ModelNotFoundError as e:
    raise SystemExit(str(e))

# Marks the final line of a /report stream (never appears in normal text).
END_MARKER = "\x1e"
REPORT_FILE = re.compile(r"^scan_[0-9_-]+\.(pdf|json)$")

# Recent scans, so "Generate PDF report" reuses the checks just shown
# instead of running them again.
_recent = {}


def scan(url: str) -> dict:
    online = app.config.get("ONLINE_CHECKS", True)
    hit = _recent.get((url, online))
    if hit and time.time() - hit[0] < 600:
        return hit[1]
    result = scan_url(model, url, online=online)
    if len(_recent) > 50:
        _recent.clear()
    _recent[(url, online)] = (time.time(), result)
    return result


def ai_choices():
    """
    The AI options for the report dropdown: (value, label, disabled) tuples,
    where value is "off" or "<provider>:<model>", plus the preselected value.
    """
    from phishscan.ai_analysis import (CLAUDE_MODEL, AIUnavailable, default_ollama_model,
                                       default_provider, ollama_models)

    # Set by `phishscan --ai X --model Y`; "off" for --no-ai.
    wanted = app.config.get("AI_DEFAULT", ":")
    want_provider, _, want_model = wanted.partition(":")
    want_provider = want_provider or default_provider()

    options = []
    try:
        installed = ollama_models()
    except AIUnavailable:
        installed = []
        options.append(("", "Ollama - not running (start the Ollama app)", True))
    for name in installed:
        options.append((f"ollama:{name}", f"Ollama: {name} (on this computer)", False))
    if not installed and not options:
        options.append(("", "Ollama - no models (run: ollama pull gemma3)", True))

    claude_model = want_model if want_provider == "claude" and want_model else CLAUDE_MODEL
    options.append((f"claude:{claude_model}", f"Claude: {claude_model} (sends the URL to Anthropic)", False))
    options.append(("off", "No AI analysis", False))

    if wanted == "off":
        selected = "off"
    elif want_provider == "claude":
        selected = f"claude:{claude_model}"
    else:
        match = next((n for n in installed if want_model in (n, n.removesuffix(":latest"))), None)
        pick = match or default_ollama_model(installed)
        # Without Ollama, don't silently switch to a cloud AI: start with
        # "No AI analysis" unless the user chose Claude themselves.
        selected = f"ollama:{pick}" if pick else "off"
    return options, selected


@app.route("/", methods=["GET", "POST"])
def index():
    result = None
    ai_options, ai_selected = [], "off"
    if request.method == "POST":
        url = request.form.get("url", "").strip()
        if url:
            result = scan(url)
            ai_options, ai_selected = ai_choices()

    return render_template("index.html", result=result,
                           ai_options=ai_options, ai_selected=ai_selected)


@app.route("/report", methods=["POST"])
def report():
    url = request.form.get("url", "").strip()
    if not url:
        abort(400)
    choice = request.form.get("ai", "off")
    use_ai = choice != "off"
    provider, _, ai_model = choice.partition(":")
    scanned_at = datetime.now()
    result = scan(url)

    def generate():
        ai = None
        if use_ai:
            from phishscan.ai_analysis import analyze

            # analyze() reports text through a callback; hand it to this
            # generator through a queue so it reaches the browser at once.
            pieces = queue.Queue()
            box = {}

            def worker():
                box["ai"] = analyze([result], on_text=pieces.put,
                                    provider=provider, model=ai_model or None)
                pieces.put(None)

            threading.Thread(target=worker, daemon=True).start()
            while (piece := pieces.get()) is not None:
                yield piece.replace(END_MARKER, "")
            ai = box["ai"]

        from phishscan.report import build_report, save_report
        json_path, pdf_path = save_report(build_report([result], ai, scanned_at))
        yield END_MARKER + json.dumps({
            "pdf": f"/reports/{pdf_path.name}",
            "json": f"/reports/{json_path.name}",
            "error": (ai or {}).get("error"),
        })

    return Response(generate(), mimetype="text/plain; charset=utf-8",
                    headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@app.route("/reports/<name>")
def download_report(name):
    if not REPORT_FILE.match(name):
        abort(404)
    folder = PDF_DIR if name.endswith(".pdf") else JSON_DIR
    return send_from_directory(folder, name, as_attachment=True)


if __name__ == "__main__":
    app.run(debug=True)
