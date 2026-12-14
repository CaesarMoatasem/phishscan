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

"""Basic sanity tests for the lexical feature extractor."""

from phishing_detector.feature_extraction import (
    FEATURE_NAMES,
    extract_features,
    extract_features_dict,
)


def test_vector_length_matches_feature_names():
    assert len(extract_features("https://www.google.com")) == len(FEATURE_NAMES)


def test_ip_address_detected():
    assert extract_features_dict("http://192.168.1.1/login")["has_ip_address"] == 1


def test_shortener_detected():
    assert extract_features_dict("https://bit.ly/3xY9z")["has_shortener"] == 1


def test_www_and_scheme_do_not_change_length():
    a = extract_features_dict("google.com")
    b = extract_features_dict("https://www.google.com")
    assert a["url_length"] == b["url_length"]


def test_sensitive_keyword_and_hyphen():
    f = extract_features_dict("http://paypal-secure-login.verify-account.com/update")
    assert f["has_sensitive_keyword"] == 1
    assert f["has_prefix_suffix"] == 1


def test_malformed_url_does_not_crash():
    extract_features("http://exa[mple.com/path")
