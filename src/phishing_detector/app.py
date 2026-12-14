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

Flask web UI. Run with:  phishscan   (or: python -m phishing_detector.app)
The live website: http://127.0.0.1:5000
"""
from flask import Flask, render_template, request

from phishing_detector.predict import ModelNotFoundError, load_model, predict_url

app = Flask(__name__)

try:
    model = load_model()
except ModelNotFoundError as e:
    raise SystemExit(str(e))


@app.route("/", methods=["GET", "POST"])
def index():
    result = None
    if request.method == "POST":
        url = request.form.get("url", "").strip()
        if url:
            result = predict_url(model, url)

    return render_template("index.html", result=result)


if __name__ == "__main__":
    app.run(debug=True)