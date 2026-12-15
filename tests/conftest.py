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

"""Shared test setup: a fixed list of popular sites and a private .env."""

from pathlib import Path

import pytest

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture(autouse=True)
def fixed_environment(monkeypatch, tmp_path):
    # The famous-site / lookalike checks use the top 1,000 sites shipped in
    # tests/fixtures, so results don't depend on what's downloaded locally.
    from phishscan import config, lookalike, settings

    top = FIXTURES / "top_domains.csv"
    monkeypatch.setattr(config, "TOP_DOMAINS_PATH", top)
    monkeypatch.setattr(lookalike, "TOP_DOMAINS_PATH", top)
    monkeypatch.setattr(lookalike, "SHARED_HOSTING_PATH", FIXTURES / "shared_hosting.txt")
    monkeypatch.setattr(lookalike, "PUBLIC_SUFFIX_PATH", FIXTURES / "public_suffixes.dat")
    lookalike._load.cache_clear()
    lookalike._shared_hosting.cache_clear()
    lookalike._public_suffixes.cache_clear()
    # Settings go to a throwaway .env, never the real one.
    monkeypatch.setattr(settings, "ENV_PATH", tmp_path / ".env")
    for key in settings.KNOWN:
        monkeypatch.delenv(key, raising=False)
    yield
    lookalike._load.cache_clear()
    lookalike._shared_hosting.cache_clear()
    lookalike._public_suffixes.cache_clear()
