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
predict.py

Loads the trained model and turns a URL into a verdict. Shared by the
web app (app.py) and the command line tool (cli.py).
"""

import pickle

import pandas as pd

from phishscan.config import MODEL_PATH
from phishscan.feature_extraction import FEATURE_NAMES, extract_features

# Human-readable explanations shown when a feature looks suspicious
RED_FLAG_LABELS = {
    "has_ip_address": "Uses a raw IP address instead of a domain name",
    "has_at": "Contains an '@' symbol (can hide the real destination)",
    "has_prefix_suffix": "Domain contains a hyphen (common in fake lookalike domains)",
    "has_https_token_in_domain": "The word 'https' appears in the domain itself (fake trust signal)",
    "has_shortener": "Uses a known URL-shortening service",
    "has_double_slash_redirect": "Contains a suspicious '//' redirect pattern in the path",
    "num_subdomains": "Unusually high number of subdomains",
    "url_length": "Unusually long URL",
}


class ModelNotFoundError(FileNotFoundError):
    """Raised when models/model.pkl has not been trained yet."""


def load_model(path=MODEL_PATH):
    """Load the trained classifier from disk."""
    if not path.exists():
        raise ModelNotFoundError(
            f"Model not found at {path}.\n"
            "Train it first:  phishscan train   "
            "(or: python -m phishscan.train_model)"
        )
    with open(path, "rb") as f:
        return pickle.load(f)


def get_red_flags(feat_dict: dict) -> list:
    flags = []
    if feat_dict.get("has_ip_address"):
        flags.append(RED_FLAG_LABELS["has_ip_address"])
    if feat_dict.get("num_at", 0) > 0:
        flags.append(RED_FLAG_LABELS["has_at"])
    if feat_dict.get("has_prefix_suffix"):
        flags.append(RED_FLAG_LABELS["has_prefix_suffix"])
    if feat_dict.get("has_https_token_in_domain"):
        flags.append(RED_FLAG_LABELS["has_https_token_in_domain"])
    if feat_dict.get("has_shortener"):
        flags.append(RED_FLAG_LABELS["has_shortener"])
    if feat_dict.get("has_double_slash_redirect"):
        flags.append(RED_FLAG_LABELS["has_double_slash_redirect"])
    if feat_dict.get("num_subdomains", 0) >= 3:
        flags.append(RED_FLAG_LABELS["num_subdomains"])
    if feat_dict.get("url_length", 0) > 75:
        flags.append(RED_FLAG_LABELS["url_length"])
    return flags


def predict_url(model, url: str) -> dict:
    """Classify one URL. Returns the dict the web template and CLI display."""
    url = url.strip()
    features = extract_features(url)
    feat_dict = dict(zip(FEATURE_NAMES, features))
    features_df = pd.DataFrame([features], columns=FEATURE_NAMES)

    prediction = model.predict(features_df)[0]
    proba = model.predict_proba(features_df)[0]
    is_legit = prediction == 1

    return {
        "url": url,
        "verdict": "Legitimate" if is_legit else "Phishing",
        "is_legit": bool(is_legit),
        "confidence": round(float(max(proba)) * 100, 1),
        "red_flags": get_red_flags(feat_dict),
        # The measured values behind the verdict, for reports.
        "features": {k: round(float(v), 4) for k, v in feat_dict.items()},
    }


# Confidence shown when a check, not the model, decides the verdict.
CHECK_CONFIDENCE = {"listed on a public phishing list": 99.0,
                    "imitates a famous website": 95.0}


def scan_url(model, url: str, online: bool = True) -> dict:
    """predict_url() plus the step-by-step checks in investigate.py.

    A URL on a phishing list or imitating a famous site is Phishing even if
    the model said Legitimate; the model's own answer stays in
    model_verdict / model_confidence, and decided_by says why.
    """
    from phishscan.investigate import investigate, summarize

    r = predict_url(model, url)
    r["checks"] = investigate(r["url"], online=online)
    decides, reason, flags = summarize(r["checks"])
    r["red_flags"] = flags + [f for f in r["red_flags"] if f not in flags]
    r["model_verdict"], r["model_confidence"] = r["verdict"], r["confidence"]
    r["decided_by"] = None
    if decides and r["is_legit"]:
        r.update(verdict="Phishing", is_legit=False,
                 confidence=CHECK_CONFIDENCE[reason], decided_by=reason)
    return r


def lookalike_available() -> bool:
    """True when data/top_domains.csv is there for the famous-site check."""
    from phishscan.config import TOP_DOMAINS_PATH
    return TOP_DOMAINS_PATH.exists()
