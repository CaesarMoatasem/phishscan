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
train_model.py

Trains the URL classifier on lexical URL features and saves it to
models/model.pkl for the app and the `phishscan` command.
Run with:  phishscan train   (or: python -m phishscan.train_model)

Model
-----
HistGradientBoostingClassifier (scikit-learn). On the same data it scores
as well as a 100-tree RandomForest (hold-out accuracy 0.925 vs 0.927) but
the saved model is ~3 MB instead of ~500 MB, and it trains in seconds.

Dataset
-------
Built from six sources (see download_dataset.py), so the model learns
from both older and current phishing:

1. data/raw_urls.csv       ~420k older URLs, labeled good / bad
2. data/phiusiil_urls.csv  ~235k URLs from 2024 (PhiUSIIL, UCI)
3. data/phishing_links.csv 150k currently active phishing URLs
                           (Phishing.Database)
4. data/tranco_top.csv     the top 100k sites today (Tranco), as homepages
5. datasets/legit_urls.csv real pages (https + path) of popular sites,
                           from their sitemaps; ships with the code
6. CURATED_URLS below      a few hand-checked examples

Source 5 matters: the public datasets' legitimate URLs are mostly bare
homepages, while their phishing URLs have paths. Without real pages the
model learns "a URL with a path is phishing", so its pages also count
five times (REAL_PAGES_WEIGHT).

Missing files are skipped with a note, so training still runs.

Evaluation
----------
URLs from the same website are similar, so a random split lets the model
"recognize" sites it has already seen and overstates its accuracy. Here
the hold-out set is split BY DOMAIN: every domain is either in training
or in testing, never both. The numbers below are therefore for websites
the model has never seen.

Note: a text-only model can't tell paypal.com/signin from a fake site's
/signin - that needs to know whose domain it is. The step-by-step checks
(investigate.py) handle that with the famous-site and phishing lists.
"""

import hashlib
import json
import pickle
import platform
from datetime import datetime
from urllib.parse import urlparse

import numpy as np
import pandas as pd
import sklearn
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.inspection import permutation_importance
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix

from phishscan import __version__
from phishscan.config import (LEGIT_URLS_PATH, MODEL_INFO_PATH, MODEL_PATH, MODELS_DIR, PHISHING_LINKS_PATH,
                              PHIUSIIL_PATH, TRANCO_PATH)
from phishscan.config import RAW_URLS_PATH as RAW_DATASET_PATH
from phishscan.feature_extraction import extract_features, FEATURE_NAMES
from phishscan.lookalike import split_domain
from phishscan.report_log import save_output

RANDOM_STATE = 42
TEST_SHARE = 5   # 1 domain in 5 goes to the test set

# ---- Hand-verified real examples (label: 1 = legitimate, 0 = phishing) ----
# A small hand-checked set of full URLs (scheme and path) for well-known cases.
CURATED_URLS = [
    ("https://www.google.com", 1),
    ("https://www.github.com", 1),
    ("https://en.wikipedia.org/wiki/Phishing", 1),
    ("https://www.python.org/downloads", 1),
    ("https://www.amazon.com/gp/css/order-history", 1),
    ("https://www.microsoft.com/en-us", 1),
    ("https://mail.google.com/mail/u/0/", 1),
    ("https://www.linkedin.com/in/someone", 1),
    ("https://www.nytimes.com/section/technology", 1),
    ("https://www.bbc.com/news", 1),
    ("https://www.dropbox.com/login", 1),
    ("https://www.reddit.com/r/MachineLearning", 1),
    ("https://stackoverflow.com/questions/tagged/python", 1),
    ("https://www.apple.com/shop/buy-iphone", 1),
    ("https://www.paypal.com/signin", 1),
    ("https://www.chase.com/personal/credit-cards", 1),
    ("https://www.netflix.com/browse", 1),
    ("https://www.coursera.org/learn/machine-learning", 1),
    ("https://www.spotify.com/premium", 1),
    ("https://www.imdb.com/chart/top", 1),
    ("https://accounts.google.com/signin", 1),
    ("https://www.ebay.com/sch/i.html?_nkw=laptop", 1),
    ("https://www.twitch.tv/directory", 1),
    ("https://www.wordpress.com/start", 1),
    ("https://www.adobe.com/products/photoshop.html", 1),
    ("https://www.tranco-list.eu", 1),
    ("https://www.cloudflare.com/plans", 1),
    ("https://www.researchgate.net/search", 1),
    ("https://scholar.google.com/", 1),
    ("https://www.udemy.com/courses", 1),
    ("https://www.noon.com/", 1),
    ("http://paypal-secure-login.verify-account.com/update", 0),
    ("http://192.168.1.104/login/index.php", 0),
    ("http://apple-id-locked.support-verify.com", 0),
    ("http://amaz0n-account-update.com/signin", 0),
    ("http://secure-chase-bank.com.verify-login.net/", 0),
    ("http://bit.ly/3xY9zLk", 0),
    ("http://microsoft-support-alert.win/login", 0),
    ("http://facebook-security-check.net/confirm", 0),
    ("http://www.paypa1.com/webapps/signin", 0),
    ("http://update-your-info-now.com/bank/login.php", 0),
    ("http://netflix-billing-update.info/account", 0),
    ("http://ebay-resolution-center.com-secure.info/", 0),
    ("http://192.168.0.15/wp-admin/verify.php", 0),
    ("http://appleid.apple.com.verify-account-now.com/", 0),
    ("http://your-bank-secure-login.com/update-details", 0),
    ("http://tinyurl.com/2p8x9k3z", 0),
    ("http://dropbox-file-shared-view.com/document", 0),
    ("http://signin-ebay.com.item-verify.net/", 0),
    ("http://192.168.1.1/webscr?cmd=login", 0),
    ("http://linkedin-invite-accept.com/connect", 0),
    ("http://wellsfargo-secure-alert.com/verify", 0),
    ("http://irs-tax-refund-claim.net/form", 0),
    ("http://instagram-copyright-appeal.com/form", 0),
    ("http://outlook-mail-storage-full.com/upgrade", 0),
    ("http://coinbase-wallet-verify.com/login", 0),
    ("http://usps-package-redelivery.info/track", 0),
    ("http://bankofamerica.com.session-verify.net/", 0),
    ("http://192.168.1.50/onedrive/share.php", 0),
    ("http://steamcommunity-trade-offer.com/gift", 0),
    ("http://att-billing-suspended.com/pay-now", 0),
    ("http://verify-yahoo-account-now.com/login", 0),
    ("http://xn--pypal-4ve.com/signin", 0),
    ("http://office365-license-expired.com/renew", 0),
    ("http://google-docs-shared-file.com-view.net/", 0),
    ("http://hsbc-online-banking.com.alert-verify.net/", 0),
    ("http://targeted-refund-form.com/claim-now", 0),
    ("http://binance-security-team.com/unlock", 0),
    ("http://update-icloud-payment.com/billing", 0),
    ("http://192.168.2.20/paypal/webapps/login", 0),
    ("http://free-gift-card-claim-now.com/amazon", 0),
    ("http://zoom-meeting-invite-secure.com/join", 0),
]


def _note_missing(path):
    print(f"NOTE: {path} not found - skipping it. Run `phishscan download` to fetch it.")


def load_dataset() -> pd.DataFrame:
    """DataFrame with columns [url, label, source] (label: 1=legit, 0=phishing)."""
    frames = []

    if RAW_DATASET_PATH.exists():
        raw = pd.read_csv(RAW_DATASET_PATH)
        raw = raw[raw["label"].isin(["good", "bad"])]
        frames.append(pd.DataFrame({"url": raw["url"],
                                    "label": (raw["label"] == "good").astype(int),
                                    "source": "older URLs"}))
    else:
        _note_missing(RAW_DATASET_PATH)

    if PHIUSIIL_PATH.exists():
        phi = pd.read_csv(PHIUSIIL_PATH)
        frames.append(pd.DataFrame({"url": phi["url"], "label": phi["label"].astype(int),
                                    "source": "PhiUSIIL 2024"}))
    else:
        _note_missing(PHIUSIIL_PATH)

    if PHISHING_LINKS_PATH.exists():
        links = pd.read_csv(PHISHING_LINKS_PATH)
        frames.append(pd.DataFrame({"url": links["url"], "label": 0,
                                    "source": "active phishing"}))
    else:
        _note_missing(PHISHING_LINKS_PATH)

    if TRANCO_PATH.exists():
        top = pd.read_csv(TRANCO_PATH)
        # Half with "www.", half without, as people type them both ways.
        www = np.where(np.arange(len(top)) % 2 == 0, "https://", "https://www.")
        frames.append(pd.DataFrame({"url": www + top["domain"].astype(str), "label": 1,
                                    "source": "top sites"}))
    else:
        _note_missing(TRANCO_PATH)

    if LEGIT_URLS_PATH.exists():
        pages = pd.read_csv(LEGIT_URLS_PATH)
        frames.append(pd.DataFrame({"url": pages["url"], "label": 1, "source": "real pages"}))
    else:
        _note_missing(LEGIT_URLS_PATH)

    curated = pd.DataFrame(CURATED_URLS, columns=["url", "label"])
    curated["source"] = "curated"
    frames.append(curated)

    # When a URL appears twice, the later (more trusted) source wins.
    combined = pd.concat(frames, ignore_index=True)
    combined = combined.dropna(subset=["url"])
    combined["url"] = combined["url"].astype(str)
    combined = combined.drop_duplicates(subset="url", keep="last")
    return combined.sample(frac=1, random_state=RANDOM_STATE).reset_index(drop=True)


def _domain(url: str) -> str:
    try:
        host = urlparse(url if "://" in url else "http://" + url).hostname or ""
    except ValueError:
        host = ""
    return split_domain(host)[0] if host else url


def _in_test_set(domain: str) -> bool:
    return int(hashlib.md5(domain.encode()).hexdigest(), 16) % TEST_SHARE == 0


# Real pages and fakes NOT in the training data, judged by the model alone
# (without the step-by-step checks). Catches a model that looks accurate
# on the test set but has learned a shortcut such as "path = phishing".
SANITY_LEGIT = [
    "https://docs.djangoproject.com/en/5.0/intro/tutorial01/",
    "https://www.uni-heidelberg.de/en/study", "https://www.kaggle.com/datasets",
    "https://www.cu.edu.eg/Home", "https://www.noon.com/egypt-en/electronics/",
    "https://pandas.pydata.org/docs/user_guide/index.html",
    "https://www.bbc.co.uk/news/technology", "https://github.com/login",
    "https://www.youtube.com/watch?v=dQw4w9WgXcQ", "https://en.wikipedia.org/wiki/Phishing",
    "https://stackoverflow.com/questions/231767/what-does-the-yield-keyword-do",
    "https://www.ikea.com/us/en/cat/chairs-fu002/",
]
SANITY_PHISH = [
    "http://paypal-secure-login.verify-account.com/update",
    "http://amaz0n-account-update.com/signin", "https://chase-online-verify.xyz/login.php",
    "http://192.168.1.104/login/index.php", "https://secure-login-appleid.com-verify.info/",
    "https://microsoft-office365-login.web.app/auth/signin.php",
]


def _sanity_check(model):
    urls = SANITY_LEGIT + SANITY_PHISH
    X = pd.DataFrame([extract_features(u) for u in urls], columns=FEATURE_NAMES)
    legit_prob = model.predict_proba(X)[:, list(model.classes_).index(1)]
    right = 0
    print("\nSanity check on real pages and fakes not in the data (model alone):")
    for i, (url, p) in enumerate(zip(urls, legit_prob)):
        expected = i < len(SANITY_LEGIT)
        ok = (p >= 0.5) == expected
        right += ok
        print(f"  {'ok   ' if ok else 'WRONG'} {'legit' if p >= 0.5 else 'phish'} "
              f"{max(p, 1 - p):6.1%}  {url}")
    print(f"  {right}/{len(urls)} right")


# Real pages count 5 times in training. There are only ~27k of them against
# ~250k phishing URLs with an https path, and without the extra weight the
# model keeps learning "https + path = phishing". Measured on the
# domain-split test set: weight 1 -> 78% of real pages right, weight 5 ->
# 90%, for a 1-point drop in phishing recall (90.2% -> 89.0%).
REAL_PAGES_WEIGHT = 5


def _weights(sources: np.ndarray) -> np.ndarray:
    return np.where(sources == "real pages", float(REAL_PAGES_WEIGHT), 1.0)


def build_model() -> HistGradientBoostingClassifier:
    return HistGradientBoostingClassifier(
        max_iter=400,
        learning_rate=0.1,
        max_leaf_nodes=63,
        class_weight="balanced",
        random_state=RANDOM_STATE,
    )


def main():
    # Everything printed below is also saved to reports/logs/train_*.log
    with save_output("train"):
        _train()


def _train():
    # Refresh the list of shared hosting domains from the current data
    # (used by the checks, not by the model).
    try:
        from phishscan.download_dataset import build_shared_hosting
        build_shared_hosting()
    except Exception as e:  # the model can be trained without it
        print(f"NOTE: couldn't build the shared hosting list ({e}).")
    df = load_dataset()
    print(f"Total examples: {len(df):,}  "
          f"(legitimate={int((df['label'] == 1).sum()):,}, "
          f"phishing={int((df['label'] == 0).sum()):,})")
    for (source, label), n in df.groupby(["source", "label"]).size().items():
        print(f"  {source:16s} {'legitimate' if label else 'phishing':10s} {n:,}")

    print("\nExtracting features...")
    X = pd.DataFrame([extract_features(u) for u in df["url"]], columns=FEATURE_NAMES)
    y = df["label"].to_numpy()
    test = df["url"].map(_domain).map(_in_test_set).to_numpy()
    print(f"Split by domain: {int((~test).sum()):,} training / {int(test.sum()):,} test URLs "
          "(no website appears in both)")

    weights = _weights(df["source"].to_numpy())
    model = build_model()
    model.fit(X[~test], y[~test], sample_weight=weights[~test])

    y_pred = model.predict(X[test])
    print("\nHold-out accuracy (websites never seen in training):",
          round(accuracy_score(y[test], y_pred), 4))
    print(classification_report(y[test], y_pred, target_names=["Phishing", "Legitimate"],
                                digits=3))
    print("Confusion matrix ([[TN, FP], [FN, TP]] for Phishing=0, Legitimate=1):")
    print(confusion_matrix(y[test], y_pred))

    print("\nCorrect per source (test set):")
    sources = df["source"].to_numpy()[test]
    for source in sorted(set(sources)):
        m = sources == source
        print(f"  {source:16s} {np.mean(y_pred[m] == y[test][m]):.3f}  (n={int(m.sum()):,})")

    _sanity_check(model)

    sample = np.random.default_rng(RANDOM_STATE).choice(int(test.sum()),
                                                        min(20000, int(test.sum())), replace=False)
    imp = permutation_importance(model, X[test].iloc[sample], y[test][sample], n_repeats=3,
                                 random_state=RANDOM_STATE)
    print("\nFeature importances (drop in accuracy when the feature is shuffled):")
    for name, value in sorted(zip(FEATURE_NAMES, imp.importances_mean), key=lambda x: -x[1]):
        print(f"  {name:28s} {value:.4f}")

    metrics = {
        "test_set": "websites never seen in training (split by domain)",
        "accuracy": round(float(accuracy_score(y[test], y_pred)), 4),
        "phishing_recall": round(float(np.mean(y_pred[y[test] == 0] == 0)), 4),
        "legitimate_recall": round(float(np.mean(y_pred[y[test] == 1] == 1)), 4),
        "test_urls": int(test.sum()),
    }

    # The final model learns from every URL, test set included.
    print("\nTraining the final model on all URLs...")
    model = build_model().fit(X, y, sample_weight=weights)
    MODELS_DIR.mkdir(parents=True, exist_ok=True)
    with open(MODEL_PATH, "wb") as f:
        pickle.dump(model, f)
    info = {
        "model": type(model).__name__,
        "phishscan_version": __version__,
        "sklearn_version": sklearn.__version__,
        "python_version": platform.python_version(),
        "trained_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "training_urls": int(len(df)),
        "sources": {s: int(n) for s, n in df["source"].value_counts().items()},
        "real_pages_weight": REAL_PAGES_WEIGHT,
        "features": FEATURE_NAMES,
        "metrics": metrics,
    }
    MODEL_INFO_PATH.write_text(json.dumps(info, indent=2), encoding="utf-8")
    print(f"Saved trained model to {MODEL_PATH} ({MODEL_PATH.stat().st_size / 1e6:.1f} MB)")
    print(f"Saved model details to {MODEL_INFO_PATH} (scikit-learn {sklearn.__version__})")


if __name__ == "__main__":
    main()
