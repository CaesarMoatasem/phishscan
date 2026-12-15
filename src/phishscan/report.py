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
report.py

Turns scan results into a report and saves it twice, with the same name:

    reports/json/scan_<date>_<time>.json   machine-readable
    reports/pdf/scan_<date>_<time>.pdf     human-readable

A report is a plain dict (see build_report); the JSON file is exactly
that dict, and the PDF is drawn from it.
"""

import json
import os
from datetime import datetime
from pathlib import Path

from fpdf import FPDF
from fpdf.enums import WrapMode, XPos, YPos

from phishscan import __version__
from phishscan.config import JSON_DIR, PDF_DIR

# Colors (R, G, B)
INK = (33, 37, 41)
MUTED = (108, 117, 125)
RED = (200, 35, 51)
GREEN = (25, 135, 84)
ACCENT = (13, 71, 161)
LIGHT = (241, 243, 245)

METHOD_NOTE = (
    "PhishScan first classifies a URL from its text (length, characters, "
    "domain shape, keywords and similar lexical features) with a "
    "gradient-boosting model. Then it checks the URL step by step: HTTP or HTTPS, "
    "whether it imitates one of the most popular sites, the phishing "
    "lists (OpenPhish, Phishing.Database, and Google Safe Browsing with a key), DNS, who owns the IP address and "
    "when the domain was registered (RDAP), and the server's HTTPS "
    "certificate. It never opens the page itself. A URL on a phishing list "
    "or imitating a famous site is reported as Phishing even if the model "
    "said Legitimate. A verdict is an estimate, not proof."
)

CHECK_LABELS = {"ok": ("OK", GREEN), "info": ("INFO", ACCENT), "warn": ("WARNING", (176, 110, 0)),
                "bad": ("DANGER", RED), "skipped": ("SKIPPED", MUTED)}


# ------------------------------------------------------------------ report
def build_report(results: list, ai_analysis: dict = None, scanned_at: datetime = None) -> dict:
    """Assemble the report dict from predict_url() results."""
    scanned_at = (scanned_at or datetime.now()).astimezone()
    phishing = sum(1 for r in results if not r["is_legit"])
    return {
        "report_id": f"scan_{scanned_at:%Y-%m-%d_%H%M%S}",
        "tool": "PhishScan",
        "tool_version": __version__,
        "generated_at": scanned_at.isoformat(timespec="seconds"),
        "classifier": "HistGradientBoostingClassifier on 21 lexical URL features",
        "summary": {
            "total": len(results),
            "phishing": phishing,
            "legitimate": len(results) - phishing,
        },
        "results": results,
        "ai_analysis": ai_analysis,
        "method": METHOD_NOTE,
    }


def save_report(report: dict, json_dir: Path = JSON_DIR, pdf_dir: Path = PDF_DIR):
    """Write the report as JSON and PDF. Returns (json_path, pdf_path)."""
    json_dir.mkdir(parents=True, exist_ok=True)
    pdf_dir.mkdir(parents=True, exist_ok=True)

    # Two scans in the same second must not overwrite each other.
    stem, n = report["report_id"], 1
    while (json_dir / f"{stem}.json").exists() or (pdf_dir / f"{stem}.pdf").exists():
        n += 1
        stem = f"{report['report_id']}_{n}"
    report["report_id"] = stem

    json_path = json_dir / f"{stem}.json"
    pdf_path = pdf_dir / f"{stem}.pdf"
    json_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    write_pdf(report, pdf_path)
    return json_path, pdf_path


# --------------------------------------------------------------------- PDF
def _find_font():
    """Regular + bold TrueType font that covers all Unicode text, if available."""
    fonts = Path(os.environ.get("WINDIR", r"C:\Windows")) / "Fonts"
    for regular, bold in [("arial.ttf", "arialbd.ttf"), ("segoeui.ttf", "segoeuib.ttf")]:
        if (fonts / regular).exists() and (fonts / bold).exists():
            return fonts / regular, fonts / bold
    # Linux (DejaVu / Liberation / Noto, wherever the distro keeps them) and macOS.
    pairs = [("DejaVuSans.ttf", "DejaVuSans-Bold.ttf"),
             ("LiberationSans-Regular.ttf", "LiberationSans-Bold.ttf"),
             ("NotoSans-Regular.ttf", "NotoSans-Bold.ttf"),
             ("Arial.ttf", "Arial Bold.ttf")]
    roots = [Path("/usr/share/fonts"), Path("/usr/local/share/fonts"),
             Path.home() / ".local/share/fonts", Path("/Library/Fonts"),
             Path("/System/Library/Fonts/Supplemental")]
    for regular, bold in pairs:
        for root in roots:
            if not root.is_dir():
                continue
            r = next(root.rglob(regular), None)
            b = next(root.rglob(bold), None)
            if r and b:
                return r, b
    return None


class _ReportPDF(FPDF):
    def __init__(self, report: dict):
        super().__init__(format="A4")
        self.report = report
        self.set_margins(18, 18, 18)
        self.set_auto_page_break(auto=True, margin=18)
        font = _find_font()
        if font:
            self.add_font("Body", "", str(font[0]))
            self.add_font("Body", "B", str(font[1]))
            self.family_name, self.unicode_ok = "Body", True
        else:
            self.family_name, self.unicode_ok = "Helvetica", False

    def txt(self, s) -> str:
        """Core PDF fonts only know Latin-1; replace anything else."""
        s = str(s)
        if self.unicode_ok:
            return s
        s = (s.replace("\u2014", "-").replace("\u2013", "-").replace("\u2019", "'")
              .replace("\u2018", "'").replace("\u201c", '"').replace("\u201d", '"')
              .replace("\u2022", "-").replace("\u2026", "..."))
        return s.encode("latin-1", "replace").decode("latin-1")

    def font(self, size, bold=False, color=INK):
        self.set_font(self.family_name, "B" if bold else "", size)
        self.set_text_color(*color)

    def header(self):
        self.font(8, color=MUTED)
        self.cell(0, 5, self.txt(f"PhishScan URL scan report  |  {self.report['report_id']}"),
                  new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        self.set_draw_color(*LIGHT)
        self.line(self.l_margin, self.get_y() + 1, self.w - self.r_margin, self.get_y() + 1)
        self.ln(5)

    def footer(self):
        self.set_y(-12)
        self.font(8, color=MUTED)
        self.cell(0, 5, self.txt(f"PhishScan {self.report['tool_version']}  -  page {self.page_no()} of {{nb}}"),
                  align="C")

    def para(self, text, size=10, color=INK, bold=False, h=5.2):
        self.font(size, bold, color)
        self.multi_cell(0, h, self.txt(text), new_x=XPos.LMARGIN, new_y=YPos.NEXT)


def write_pdf(report: dict, path: Path) -> None:
    pdf = _ReportPDF(report)
    pdf.alias_nb_pages()
    pdf.add_page()

    # Title
    pdf.font(22, bold=True, color=ACCENT)
    pdf.cell(0, 11, "PhishScan", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.font(13, color=INK)
    pdf.cell(0, 7, "URL Scan Report", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    generated = datetime.fromisoformat(report["generated_at"])
    zone = generated.strftime("%Z") or generated.strftime("UTC%z")
    pdf.para(f"Generated {generated:%A, %d %B %Y at %H:%M:%S} ({zone})", size=9, color=MUTED)
    pdf.ln(4)

    # Summary box
    s = report["summary"]
    pdf.set_fill_color(*LIGHT)
    pdf.font(11, bold=True)
    pdf.cell(0, 9, pdf.txt(f"  {s['total']} URL(s) scanned:   "
                           f"{s['phishing']} phishing   |   {s['legitimate']} legitimate"),
             fill=True, new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.ln(5)

    # One section per URL
    for i, r in enumerate(report["results"], 1):
        if pdf.get_y() > pdf.h - 90:
            pdf.add_page()
        pdf.font(12, bold=True, color=ACCENT)
        pdf.cell(0, 7, f"Result {i}", new_x=XPos.LMARGIN, new_y=YPos.NEXT)

        pdf.font(10)
        pdf.multi_cell(0, 5.2, pdf.txt(r["url"]), wrapmode=WrapMode.CHAR,
                       new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.ln(1)

        color = GREEN if r["is_legit"] else RED
        pdf.font(14, bold=True, color=color)
        how = r.get("label") or f"{r['confidence']}% confidence"
        pdf.cell(0, 8, pdf.txt(f"{r['verdict'].upper()}   ({how})"),
                 new_x=XPos.LMARGIN, new_y=YPos.NEXT)

        if r.get("decided_by"):
            pdf.para(f"Decided by the checks: {r['decided_by']} (the model alone said "
                     f"{r['model_verdict']}, {r['model_confidence']}%).", size=9.5, color=MUTED)

        if r.get("checks"):
            pdf.font(10, bold=True)
            pdf.cell(0, 6, "Step-by-step checks", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
            for c in r["checks"]:
                label, col = CHECK_LABELS[c["status"]]
                pdf.font(9.5, bold=True, color=col)
                pdf.cell(0, 5.2, pdf.txt(f"{c['step']}. {c['name']}  -  {label}"),
                         new_x=XPos.LMARGIN, new_y=YPos.NEXT)
                pdf.para(f"     {c['finding']}", size=9.5)
            pdf.ln(2)

        pdf.font(10, bold=True)
        pdf.cell(0, 6, "Red flags", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        if r["red_flags"]:
            for flag in r["red_flags"]:
                pdf.para(f"  -  {flag}", size=10)
        else:
            pdf.para("  None - no suspicious lexical patterns detected.", size=10, color=MUTED)
        pdf.ln(2)

        features = r.get("features") or {}
        if features:
            pdf.font(10, bold=True)
            pdf.cell(0, 6, "Measured features", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
            pdf.font(8.5)
            items = [(k, f"{v:g}") for k, v in features.items()]
            half = (len(items) + 1) // 2
            left, right = items[:half], items[half:]
            with pdf.table(col_widths=(34, 14, 34, 14), line_height=4.6,
                           first_row_as_headings=False, borders_layout="NONE",
                           cell_fill_color=LIGHT, cell_fill_mode="ROWS",
                           text_align=("LEFT", "RIGHT", "LEFT", "RIGHT")) as table:
                for j in range(half):
                    row = table.row()
                    row.cell(left[j][0]); row.cell(left[j][1])
                    if j < len(right):
                        row.cell(right[j][0]); row.cell(right[j][1])
                    else:
                        row.cell(""); row.cell("")
        pdf.ln(6)

    # AI analysis
    ai = report.get("ai_analysis")
    pdf.font(12, bold=True, color=ACCENT)
    pdf.cell(0, 7, "AI analysis", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    if ai and ai.get("text"):
        when = datetime.fromisoformat(ai["generated_at"])
        pdf.para(f"Written by {ai['model']} via {ai['provider']} on {when:%d %B %Y at %H:%M:%S}. "
                 "AI-generated - check important conclusions yourself.", size=8.5, color=MUTED)
        pdf.ln(1)
        for line in ai["text"].splitlines():
            stripped = line.strip()
            if not stripped:
                pdf.ln(2)
            elif stripped.isupper() and len(stripped) < 60:
                pdf.para(stripped, size=10, bold=True)
            else:
                pdf.para(stripped, size=10)
    else:
        reason = (ai or {}).get("error") or "AI analysis was not requested for this scan."
        pdf.para(reason, size=10, color=MUTED)
    pdf.ln(4)

    # Method
    pdf.font(10, bold=True)
    pdf.cell(0, 6, "How this scan works", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.para(report["method"], size=9, color=MUTED, h=4.6)

    pdf.output(str(path))
