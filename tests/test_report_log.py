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

"""The report log copies printed output into reports/logs."""

from phishscan import report_log


def test_save_output_writes_log(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(report_log, "LOGS_DIR", tmp_path)

    with report_log.save_output("train") as path:
        print("Hold-out accuracy: 0.92")

    assert path.parent == tmp_path
    assert path.name.startswith("train_") and path.suffix == ".log"
    assert "Hold-out accuracy: 0.92" in path.read_text(encoding="utf-8")
    assert "Hold-out accuracy: 0.92" in capsys.readouterr().out
