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

import json
import pickle
import sys
import warnings

import pandas as pd

from phishscan.config import MODEL_INFO_PATH, MODEL_PATH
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
    """Raised when models/model.pkl is missing or can't be used."""


def model_info(path=MODEL_INFO_PATH) -> dict:
    """What models/model.json says about the trained model ({} if unknown)."""
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def load_model(path=MODEL_PATH, info_path=MODEL_INFO_PATH):
    """Load the trained classifier from disk.

    A pickled scikit-learn model only loads reliably with the scikit-learn
    version that saved it, so models/model.json records that version and a
    mismatch gives a clear "retrain" message instead of a crash.
    """
    retrain = "Retrain it for this computer:  phishscan train   (takes a few minutes)"
    if not path.exists():
        raise ModelNotFoundError(
            f"Model not found at {path}.\n"
            "Train it first:  phishscan train   "
            "(or: python -m phishscan.train_model)"
        )
    info = model_info(info_path)
    if info.get("features") and info["features"] != FEATURE_NAMES:
        raise ModelNotFoundError(
            "The trained model uses different URL features than this version of "
            f"PhishScan.\n{retrain}")
    import sklearn
    trained_with = info.get("sklearn_version")
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")   # sklearn's InconsistentVersionWarning
            with open(path, "rb") as f:
                model = pickle.load(f)
    except Exception as e:
        made = f"scikit-learn {trained_with}" if trained_with else "another scikit-learn version"
        raise ModelNotFoundError(
            f"The trained model can't be loaded: it was made with {made}, and this "
            f"computer has scikit-learn {sklearn.__version__} ({type(e).__name__}).\n"
            f"{retrain}") from e
    if trained_with and trained_with != sklearn.__version__:
        print(f"Note: the model was trained with scikit-learn {trained_with}; this computer "
              f"has {sklearn.__version__}. If results look wrong: phishscan train",
              file=sys.stderr)
    return model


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


# When a check, not the model, decides the verdict, a label is shown
# instead of a percentage: the checks give evidence, not a probability.
CHECK_LABELS = {"listed on a public phishing list": "On a phishing list",
                "imitates a famous website": "Imitates a famous site",
                "one of the most popular websites, on no phishing list": "Trusted site",
                "an established, well-known website with a valid "
                "certificate and on no phishing list": "Established site"}


def confidence_text(r: dict) -> str:
    """'Trusted site' when a check decided, otherwise '87.3% confidence'."""
    return r.get("label") or f"{r['confidence']}% confidence"


def scan_url(model, url: str, online: bool = True) -> dict:
    """predict_url() plus the step-by-step checks in investigate.py.

    A URL on a phishing list or imitating a famous site is Phishing even if
    the model said Legitimate, and a trusted top site (github.com/login) is
    Legitimate even if the model said Phishing. The model's own answer stays
    in model_verdict / model_confidence. When a check decides, "label" says
    which kind of evidence it was ("Trusted site") and "confidence" is None,
    as the checks don't give a probability; decided_by says why when the
    checks changed the model's verdict.
    """
    from phishscan.investigate import investigate, summarize

    r = predict_url(model, url)
    r["checks"] = investigate(r["url"], online=online)
    decided, reason, flags = summarize(r["checks"])
    r["red_flags"] = flags + [f for f in r["red_flags"] if f not in flags]
    r["model_verdict"], r["model_confidence"] = r["verdict"], r["confidence"]
    r["decided_by"], r["label"] = None, None
    if decided:
        r.update(label=CHECK_LABELS[reason], confidence=None)
        if decided != r["verdict"]:
            r.update(verdict=decided, is_legit=decided == "Legitimate", decided_by=reason)
    return r


def lookalike_available() -> bool:
    """True when data/top_domains.csv is there for the famous-site check."""
    from phishscan.config import TOP_DOMAINS_PATH
    return TOP_DOMAINS_PATH.exists()
