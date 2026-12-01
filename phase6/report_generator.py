"""
report_generator.py
===================
Generates a structured JSON report and a formatted PDF intelligence report
from the Phase 4 gap analysis output.

The PDF is formatted for two audiences:
  - Technical teams: control-level detail, confidence scores, risk scores
  - Non-technical stakeholders: executive summary, plain-English recommendations

Requires: reportlab, openai

Usage:
  python report_generator.py --input data/gaps.json --output reports/
"""

import json
import os
import argparse
from pathlib import Path
from datetime import datetime, timezone
from dotenv import load_dotenv

from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.lib import colors
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, HRFlowable
)

load_dotenv()


# ---------------------------------------------------------------------------
# Risk level colors for PDF
# ---------------------------------------------------------------------------

RISK_COLORS = {
    "CRITICAL": colors.HexColor("#C0392B"),
    "HIGH":     colors.HexColor("#E67E22"),
    "MEDIUM":   colors.HexColor("#F1C40F"),
    "LOW":      colors.HexColor("#27AE60"),
}


# ---------------------------------------------------------------------------
# Narrative writer (GPT-4)
# ---------------------------------------------------------------------------

class NarrativeWriter:
    """
    Writes the plain-English executive summary.

    By default this is GPT-4. With offline=True it falls back to a
    deterministic template built from the same numbers, so the report can be
    produced with no API key, no network, and no data leaving the machine.
    """

    def __init__(self, offline: bool = False, model: str | None = None):
        self.offline = offline
        self.model   = model or os.getenv("OPENAI_MODEL", "gpt-4")
        self.client  = None
        if not offline:
            api_key = os.getenv("OPENAI_API_KEY")
            if not api_key:
                raise EnvironmentError(
                    "OPENAI_API_KEY not set. Add it to your .env file, "
                    "or run with --offline for a template summary."
                )
            from openai import OpenAI  # lazy: offline runs need no openai package
            self.client = OpenAI(api_key=api_key)

    # ------------------------------------------------------------------

    def write_executive_summary(self, gap_report: dict) -> str:
        if self.offline:
            return self._template_summary(gap_report)
        return self._llm_summary(gap_report)

    def _template_summary(self, gap_report: dict) -> str:
        """Deterministic summary from the gap numbers - no API call."""
        summary  = gap_report["summary"]
        baseline = gap_report["baseline"].upper()
        priorities = gap_report.get("priorities") or [
            g for g in gap_report["gaps"]
            if g["status"] == "GAP" and g["risk_level"] in ("CRITICAL", "HIGH")
        ][:5]
        top_ids = ", ".join(g["control_id"] for g in priorities[:5]) or "none"
        first_action = priorities[0].get("recommendation") if priorities else (
            "Keep the controls you already have in place under regular review."
        )

        para1 = (
            f"This audit checked your systems against the NIST SP 800-53 {baseline} baseline, "
            f"a standard set of {gap_report['total_required']} security practices used across "
            f"government and nonprofit organizations. Of those, {summary['met']} are clearly in "
            f"place, {summary['partial']} are partly in place, and {summary['gap']} have no "
            f"supporting evidence in the data we were able to read. That works out to an overall "
            f"compliance level of {summary['compliance_pct']} percent."
        )
        para2 = (
            "A gap does not mean something has gone wrong today. It means that if something did "
            "go wrong - a stolen laptop, a guessed password, a ransomware email - there is no "
            "safeguard in place to catch it or to limit the damage. The areas carrying the most "
            f"risk right now are {top_ids}. They were ranked by how sensitive the affected area is "
            "and how likely it is to be exploited, so the order reflects what would hurt most."
        )
        para3 = (
            f"The single most useful thing to do first is this: {first_action} "
            "The Priority Remediation table in this report lists the rest in order. None of these "
            "items require buying new software; most are settings changes or a short written "
            "procedure. Working down that list in order will raise the compliance figure above and, "
            "more importantly, close the paths an attacker could use to reach the donor, client or "
            "patient records this organization holds."
        )
        return "\n\n".join([para1, para2, para3])

    def _llm_summary(self, gap_report: dict) -> str:
        summary = gap_report["summary"]
        baseline = gap_report["baseline"].upper()
        top_gaps = [
            g for g in gap_report["gaps"]
            if g["status"] == "GAP" and g["risk_level"] in ("CRITICAL", "HIGH")
        ][:5]

        prompt = f"""
Write a 3-paragraph executive summary for a nonprofit security compliance audit report.

Baseline: NIST SP 800-53 {baseline}
Controls Met: {summary['met']}
Controls Partial: {summary['partial']}
Controls with Gaps: {summary['gap']}
Overall Compliance: {summary['compliance_pct']}%
Top High-Risk Gaps: {', '.join(g['control_id'] for g in top_gaps)}

Write in plain English for a nonprofit executive director with no technical background.
Explain what the numbers mean, what is at risk, and what immediate actions to take.
Do not use jargon. Do not use bullet points. Write in paragraphs.
        """.strip()

        response = self.client.chat.completions.create(
            model       = self.model,
            messages    = [{"role": "user", "content": prompt}],
            temperature = 0.4,
            max_tokens  = 600,
        )
        return response.choices[0].message.content.strip()


# ---------------------------------------------------------------------------
# PDF builder
# ---------------------------------------------------------------------------

class PDFBuilder:
    """Builds the formatted PDF report using ReportLab."""

    def __init__(self, output_path: str):
        self.output_path = output_path
        self.styles      = getSampleStyleSheet()
        self._add_custom_styles()

    def _add_custom_styles(self):
        self.styles.add(ParagraphStyle(
            name      = "SectionHeader",
            parent    = self.styles["Heading2"],
            textColor = colors.HexColor("#2C3E50"),
            spaceAfter = 6,
        ))
        self.styles.add(ParagraphStyle(
            name      = "BodyText2",
            parent    = self.styles["Normal"],
            spaceAfter = 8,
            leading   = 16,
        ))

    def build(self, gap_report: dict, executive_summary: str) -> str:
        doc      = SimpleDocTemplate(self.output_path, pagesize=letter,
                                     rightMargin=inch, leftMargin=inch,
                                     topMargin=inch, bottomMargin=inch)
        story    = []
        styles   = self.styles
        now      = datetime.now(timezone.utc).strftime("%B %d, %Y")

        # Title
        story.append(Paragraph("SecureForGood Compliance Audit Report", styles["Title"]))
        story.append(Paragraph(f"Generated: {now} | Baseline: NIST SP 800-53 {gap_report['baseline'].upper()}", styles["Normal"]))
        story.append(Spacer(1, 0.3 * inch))
        story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor("#2C3E50")))
        story.append(Spacer(1, 0.2 * inch))

        # Executive summary
        story.append(Paragraph("Executive Summary", styles["SectionHeader"]))
        for para in executive_summary.split("\n\n"):
            story.append(Paragraph(para.strip(), styles["BodyText2"]))
        story.append(Spacer(1, 0.2 * inch))

        # Summary scorecard
        summary = gap_report["summary"]
        story.append(Paragraph("Compliance Scorecard", styles["SectionHeader"]))
        scorecard_data = [
            ["Metric", "Value"],
            ["Overall Compliance", f"{summary['compliance_pct']}%"],
            ["Controls Met",       str(summary["met"])],
            ["Controls Partial",   str(summary["partial"])],
            ["Controls with Gaps", str(summary["gap"])],
            ["Total Required",     str(gap_report["total_required"])],
        ]
        story.append(self._make_table(scorecard_data))
        story.append(Spacer(1, 0.3 * inch))

        # Priority remediation - the ordered to-do list
        priorities = gap_report.get("priorities") or []
        if priorities:
            story.append(Paragraph("Priority Remediation", styles["SectionHeader"]))
            story.append(Paragraph(
                "Work through these in order. They are ranked by risk score, highest first.",
                styles["BodyText2"]))
            prio_data = [["#", "Control", "Risk", "What to do"]]
            for i, g in enumerate(priorities, start=1):
                prio_data.append([
                    str(i),
                    "%s<br/>%s" % (g["control_id"], g["risk_level"]),
                    str(g["risk_score"]),
                    ("<b>%s</b><br/>%s" % (g["title"], g.get("recommendation", "")))
                    if g.get("title") else g.get("recommendation", ""),
                ])
            story.append(self._make_priority_table(prio_data))
            story.append(Spacer(1, 0.3 * inch))

        # Gap detail table
        story.append(Paragraph("Gap Analysis Detail", styles["SectionHeader"]))
        gap_data = [["Control ID", "Status", "Confidence", "Risk Score", "Risk Level"]]
        for g in gap_report["gaps"]:
            if g["status"] != "MET":
                gap_data.append([
                    g["control_id"],
                    g["status"],
                    f"{g['confidence']:.0%}",
                    str(g["risk_score"]),
                    g["risk_level"],
                ])
        story.append(self._make_gap_table(gap_data))

        doc.build(story)
        return self.output_path

    def _make_priority_table(self, data: list) -> Table:
        cell = ParagraphStyle(name="Cell", parent=self.styles["Normal"], fontSize=8.5, leading=11)
        head = ParagraphStyle(name="CellHead", parent=cell, textColor=colors.white,
                              fontName="Helvetica-Bold")
        body = [[Paragraph(str(c), head) for c in data[0]]]
        for row in data[1:]:
            body.append([Paragraph(str(c), cell) for c in row])

        t = Table(body, colWidths=[0.3 * inch, 0.9 * inch, 0.5 * inch, 4.3 * inch], repeatRows=1)
        style = [
            ("BACKGROUND",     (0, 0), (-1, 0), colors.HexColor("#2C3E50")),
            ("GRID",           (0, 0), (-1, -1), 0.5, colors.HexColor("#BDC3C7")),
            ("VALIGN",         (0, 0), (-1, -1), "TOP"),
            ("PADDING",        (0, 0), (-1, -1), 5),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F4F6F7")]),
        ]
        for i, row in enumerate(data[1:], start=1):
            level = str(row[1]).split("<br/>")[-1]
            color = RISK_COLORS.get(level)
            if color is not None:
                style.append(("BACKGROUND", (2, i), (2, i), color))
                if level in ("CRITICAL", "HIGH"):
                    style.append(("TEXTCOLOR", (2, i), (2, i), colors.white))
        t.setStyle(TableStyle(style))
        return t

    def _make_table(self, data: list) -> Table:
        t = Table(data, colWidths=[3 * inch, 2 * inch])
        t.setStyle(TableStyle([
            ("BACKGROUND",  (0, 0), (-1, 0), colors.HexColor("#2C3E50")),
            ("TEXTCOLOR",   (0, 0), (-1, 0), colors.white),
            ("FONTNAME",    (0, 0), (-1, 0), "Helvetica-Bold"),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#ECF0F1")]),
            ("GRID",        (0, 0), (-1, -1), 0.5, colors.HexColor("#BDC3C7")),
            ("FONTSIZE",    (0, 0), (-1, -1), 10),
            ("PADDING",     (0, 0), (-1, -1), 6),
        ]))
        return t

    def _make_gap_table(self, data: list) -> Table:
        t = Table(data, colWidths=[1.1*inch, 1.0*inch, 1.0*inch, 1.0*inch, 1.1*inch])
        style = [
            ("BACKGROUND",  (0, 0), (-1, 0), colors.HexColor("#2C3E50")),
            ("TEXTCOLOR",   (0, 0), (-1, 0), colors.white),
            ("FONTNAME",    (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE",    (0, 0), (-1, -1), 9),
            ("GRID",        (0, 0), (-1, -1), 0.5, colors.HexColor("#BDC3C7")),
            ("PADDING",     (0, 0), (-1, -1), 5),
        ]
        # Color-code risk level cells
        for i, row in enumerate(data[1:], start=1):
            risk = row[4] if len(row) > 4 else ""
            color = RISK_COLORS.get(risk, colors.white)
            style.append(("BACKGROUND", (4, i), (4, i), color))
            if risk in ("CRITICAL", "HIGH"):
                style.append(("TEXTCOLOR", (4, i), (4, i), colors.white))
        t.setStyle(TableStyle(style))
        return t


# ---------------------------------------------------------------------------
# Report generator (orchestrates JSON + PDF)
# ---------------------------------------------------------------------------

class ReportGenerator:

    def __init__(self, gaps_path: str = "data/gaps.json", output_dir: str = "reports/",
                 offline: bool = False):
        self.gaps_path  = gaps_path
        self.offline    = offline
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)

    def generate(self) -> dict:
        with open(self.gaps_path) as f:
            gap_report = json.load(f)

        timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")

        # Write structured JSON report
        json_path = self.output_dir / f"audit_report_{timestamp}.json"
        with open(json_path, "w") as f:
            json.dump(gap_report, f, indent=2)
        print(f"[+] JSON report written to {json_path}")

        # Generate executive summary
        writer = NarrativeWriter(offline=self.offline)
        mode   = "offline template" if self.offline else writer.model
        print("[*] Generating executive summary (%s)..." % mode)
        summary = writer.write_executive_summary(gap_report)

        # Build PDF
        pdf_path = self.output_dir / f"audit_report_{timestamp}.pdf"
        builder  = PDFBuilder(str(pdf_path))
        builder.build(gap_report, summary)
        print(f"[+] PDF report written to {pdf_path}")

        return {"json": str(json_path), "pdf": str(pdf_path)}


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(description="SecureForGood - Report Generator")
    parser.add_argument("--input",  type=str, default="data/gaps.json", help="Gap analysis JSON from Phase 4")
    parser.add_argument("--output", type=str, default="reports/",       help="Output directory")
    parser.add_argument("--offline", action="store_true",
                        help="Write the executive summary from a template instead of calling the API")
    args = parser.parse_args()

    generator = ReportGenerator(gaps_path=args.input, output_dir=args.output, offline=args.offline)
    paths     = generator.generate()
    print(f"[+] Done. Reports at: {paths}")


if __name__ == "__main__":
    main()
