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
report_log.py

Saves everything a run prints (training metrics, model comparison) into
reports/logs/<name>_<date>_<time>.log, while still showing it on screen.
"""

import contextlib
import sys
from datetime import datetime

from phishscan.config import LOGS_DIR


class _Tee:
    """A stream that writes to several streams at once."""

    def __init__(self, *streams):
        self.streams = streams

    def write(self, text):
        for s in self.streams:
            s.write(text)
        return len(text)

    def flush(self):
        for s in self.streams:
            s.flush()

    def isatty(self):
        return False


@contextlib.contextmanager
def save_output(name: str):
    """Copy everything printed inside this block into a report log file."""
    LOGS_DIR.mkdir(parents=True, exist_ok=True)
    path = LOGS_DIR / f"{name}_{datetime.now():%Y-%m-%d_%H%M%S}.log"
    with open(path, "w", encoding="utf-8") as log:
        log.write(f"PhishScan {name} report - {datetime.now():%Y-%m-%d %H:%M:%S}\n\n")
        with contextlib.redirect_stdout(_Tee(sys.stdout, log)):
            yield path
    print(f"Report saved to {path}")
