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
    /report   (POST)     scan a URL, stream Claude's analysis live, then save
                         the PDF + JSON report; the last line of the stream
                         says where to download them
    /reports/<file>      download a saved report (PDF or JSON)
"""
import json
import queue
import re
import threading
from datetime import datetime

from flask import Flask, Response, abort, render_template, request, send_from_directory

from phishscan.config import JSON_DIR, PDF_DIR
from phishscan.predict import ModelNotFoundError, load_model, predict_url

app = Flask(__name__)

try:
    model = load_model()
except ModelNotFoundError as e:
    raise SystemExit(str(e))

# Marks the final line of a /report stream (never appears in normal text).
END_MARKER = "\x1e"
REPORT_FILE = re.compile(r"^scan_[0-9_-]+\.(pdf|json)$")


@app.route("/", methods=["GET", "POST"])
def index():
    result = None
    if request.method == "POST":
        url = request.form.get("url", "").strip()
        if url:
            result = predict_url(model, url)

    return render_template("index.html", result=result)


@app.route("/report", methods=["POST"])
def report():
    url = request.form.get("url", "").strip()
    if not url:
        abort(400)
    use_ai = request.form.get("ai", "1") != "0"
    scanned_at = datetime.now()
    result = predict_url(model, url)

    def generate():
        ai = None
        if use_ai:
            from phishscan.ai_analysis import analyze

            # analyze() reports text through a callback; hand it to this
            # generator through a queue so it reaches the browser at once.
            pieces = queue.Queue()
            box = {}

            def worker():
                box["ai"] = analyze([result], on_text=pieces.put)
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
