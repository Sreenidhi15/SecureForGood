"""
report_generator.py
===================
Generates a structured JSON report and a formatted PDF intelligence report
from the Phase 4 gap analysis output.

The PDF is written for someone who has never seen a compliance report before.
A control ID like "AC-7" means nothing to an executive director, and a table of
158 of them means less than nothing, so the document is built to be read in
layers:

  Cover            one number, and what it is a number of
  Executive summary the model's plain-English account, no jargon
  How to read this  what MET / PARTIAL / GAP, risk and confidence actually mean
  At a glance       the same figures as pictures, for people who skim
  Priority actions  ten cards: what to fix, why it matters, what to do
  By control family where the weaknesses cluster
  Full detail       every unmet control, for the technical reader
  Glossary          the vocabulary, in one place

Requires: reportlab, plus whichever provider SDK phase3/llm_client.py needs

Usage:
  python phase6/report_generator.py --input data/gaps.json --output reports/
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
from reportlab.lib.enums import TA_CENTER, TA_JUSTIFY
from reportlab.lib import colors
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, HRFlowable,
    PageBreak, KeepTogether,
)
from reportlab.graphics.shapes import Drawing, Rect, String, Circle
from reportlab.graphics.charts.piecharts import Pie
from reportlab.graphics.charts.barcharts import HorizontalBarChart

load_dotenv()


# ---------------------------------------------------------------------------
# Palette
# ---------------------------------------------------------------------------

INK        = colors.HexColor("#1B2733")   # near-black for text
SLATE      = colors.HexColor("#44576B")   # secondary text
RULE       = colors.HexColor("#C9D3DC")   # hairlines
WASH       = colors.HexColor("#F2F5F8")   # table banding / callout fill
ACCENT     = colors.HexColor("#1F6F8B")   # headings, cover band

RISK_COLORS = {
    "CRITICAL": colors.HexColor("#A33025"),
    "HIGH":     colors.HexColor("#D06224"),
    "MEDIUM":   colors.HexColor("#DFA71B"),
    "LOW":      colors.HexColor("#2E8B57"),
}

STATUS_COLORS = {
    "MET":     colors.HexColor("#2E8B57"),
    "PARTIAL": colors.HexColor("#DFA71B"),
    "GAP":     colors.HexColor("#A33025"),
}


# ---------------------------------------------------------------------------
# NIST SP 800-53 Rev 5 control families
# ---------------------------------------------------------------------------
# The report groups by these so a reader can see that, say, every single
# Contingency Planning control is missing - which is a different and more
# useful fact than "147 controls are missing".

FAMILIES = {
    "AC": ("Access Control",                      "Who can get into what."),
    "AT": ("Awareness and Training",              "Whether staff know the rules."),
    "AU": ("Audit and Accountability",            "Whether you can tell what happened."),
    "CA": ("Assessment and Monitoring",           "Checking your own controls work."),
    "CM": ("Configuration Management",            "Keeping systems set up safely."),
    "CP": ("Contingency Planning",                "Carrying on after something breaks."),
    "IA": ("Identification and Authentication",   "Proving people are who they claim."),
    "IR": ("Incident Response",                   "What you do when something goes wrong."),
    "MA": ("Maintenance",                         "Servicing systems without exposing them."),
    "MP": ("Media Protection",                    "Looking after disks, drives and paper."),
    "PE": ("Physical and Environmental",          "Locks, doors and power."),
    "PL": ("Planning",                            "Having the plan written down."),
    "PM": ("Program Management",                  "Running security as an ongoing thing."),
    "PS": ("Personnel Security",                  "Joiners, movers and leavers."),
    "PT": ("PII Processing and Transparency",     "Handling personal data lawfully."),
    "RA": ("Risk Assessment",                     "Knowing what could hurt you."),
    "SA": ("System and Services Acquisition",     "Buying and building safely."),
    "SC": ("System and Communications Protection", "Protecting data in transit."),
    "SI": ("System and Information Integrity",    "Spotting and fixing problems."),
    "SR": ("Supply Chain Risk Management",         "Risk that arrives through vendors."),
}


def family_of(control_id: str) -> str:
    """'AC-7' and 'AC-7(2)' both belong to family 'AC'."""
    return control_id.split("-", 1)[0].strip().upper()


# ---------------------------------------------------------------------------
# Narrative writer
# ---------------------------------------------------------------------------

class NarrativeWriter:
    """
    Asks the model for the two pieces of prose in the report: the executive
    summary, and one "why this matters" line per priority action.

    The model is reached through phase3/llm_client.py, so the provider is a
    .env setting. Pass `client` to supply your own - the test suite passes a
    stub, which is why nothing here builds a provider client when one is given.
    """

    SYSTEM_PROMPT = (
        "You write security compliance summaries for nonprofit leaders who have no "
        "technical background: executive directors, board members, office managers. "
        "You explain what the numbers mean, what is actually at risk, and what to do "
        "first. You never use jargon, bullet points, or headings. You write exactly "
        "three paragraphs of plain prose, separated by blank lines."
    )

    EXPLAIN_SYSTEM_PROMPT = (
        "You explain security requirements to nonprofit staff who have no technical "
        "background. For each control you are given, write one sentence saying what "
        "goes wrong in practice if it is missing - a concrete consequence someone "
        "would recognise, not a restatement of the requirement. Never use jargon and "
        "never mention the control ID. Reply with JSON only."
    )

    def __init__(self, client=None):
        if client is not None:
            self.client = client
        else:
            try:
                from phase3.llm_client import LLMClient
            except ImportError:  # pragma: no cover - script-style fallback
                import sys
                sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
                from phase3.llm_client import LLMClient
            self.client = LLMClient()

    @property
    def model(self) -> str:
        return getattr(self.client, "model", "unknown-model")

    def describe(self) -> str:
        return self.client.describe() if hasattr(self.client, "describe") else self.model

    # ------------------------------------------------------------------
    # Executive summary
    # ------------------------------------------------------------------

    def build_prompt(self, gap_report: dict) -> str:
        summary = gap_report["summary"]
        baseline = gap_report["baseline"].upper()
        priorities = gap_report.get("priorities") or [
            g for g in gap_report["gaps"]
            if g["status"] == "GAP" and g["risk_level"] in ("CRITICAL", "HIGH")
        ][:5]

        worst = "\n".join(
            f"- {g['control_id']} ({g.get('title') or 'control'}), risk {g['risk_score']} "
            f"{g['risk_level']}: {g.get('recommendation', '')}"
            for g in priorities[:5]
        ) or "- none"

        return f"""
Write the executive summary for this security compliance audit.

Baseline: NIST SP 800-53 {baseline}
Controls required: {gap_report['total_required']}
Controls met: {summary['met']}
Controls partly met: {summary['partial']}
Controls with no evidence: {summary['gap']}
Overall compliance: {summary['compliance_pct']}%

The highest-risk unmet controls, worst first:
{worst}

Paragraph one: what was checked and what the numbers mean.
Paragraph two: what is actually at risk, naming the specific controls above.
Paragraph three: the single most important thing to do first, and what doing
the rest of the list achieves.
""".strip()

    def write_executive_summary(self, gap_report: dict) -> str:
        raw = self.client.complete(
            system=self.SYSTEM_PROMPT,
            user=self.build_prompt(gap_report),
            max_tokens=900,
        )
        text = raw.strip()
        if not text:
            raise RuntimeError(
                "The model returned an empty executive summary. "
                "Check the provider's status and rate limits, then re-run."
            )
        return text

    # ------------------------------------------------------------------
    # "Why this matters", one line per priority
    # ------------------------------------------------------------------

    def build_explanations_prompt(self, priorities: list) -> str:
        items = "\n".join(
            f'- id "{g["control_id"]}": {g.get("title") or "control"} - '
            f'the requirement is: {g.get("recommendation", "")}'
            for g in priorities
        )
        ids = ", ".join(f'"{g["control_id"]}"' for g in priorities)
        return f"""
These security requirements are missing from a small nonprofit's systems.

{items}

For each one, write a single sentence describing what an attacker or an
accident could actually do while it is missing. Concrete and specific.

Reply with a JSON object of this exact shape, with one key per requirement
and no other keys:

{{"why_it_matters": {{{ids[:200]}: "one sentence", ...}}}}
""".strip()

    def write_priority_explanations(self, gap_report: dict) -> dict:
        """
        One extra model call for the whole priority list, not one per item.

        Returns {control_id: sentence}. A failure here returns {} rather than
        raising: the explanations enrich the report, and losing them is not a
        reason to lose the audit that took real API calls to produce.
        """
        priorities = gap_report.get("priorities") or []
        if not priorities:
            return {}

        try:
            raw = self.client.complete(
                system=self.EXPLAIN_SYSTEM_PROMPT,
                user=self.build_explanations_prompt(priorities),
                max_tokens=1200,
            )
        except Exception as exc:                        # pragma: no cover
            print(f"[WARN] could not get the 'why this matters' lines: {exc}")
            return {}

        try:
            from phase3.llm_client import parse_json_response
        except ImportError:  # pragma: no cover - script-style fallback
            import sys
            sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
            from phase3.llm_client import parse_json_response

        try:
            payload = parse_json_response(raw)
        except ValueError:
            print("[WARN] the 'why this matters' reply was not JSON; "
                  "the report will omit those lines.")
            return {}

        explanations = payload.get("why_it_matters", payload)
        if not isinstance(explanations, dict):
            return {}

        wanted = {g["control_id"] for g in priorities}
        return {
            str(k).strip().upper(): str(v).strip()
            for k, v in explanations.items()
            if str(k).strip().upper() in wanted and isinstance(v, str) and v.strip()
        }


# ---------------------------------------------------------------------------
# PDF
# ---------------------------------------------------------------------------

class PDFBuilder:
    """Builds the formatted PDF report using ReportLab."""

    def __init__(self, output_path: str, generated_at: datetime | None = None):
        self.output_path = output_path
        # Passed in rather than read from the clock here, so the cover, every
        # page footer, the JSON report and the filename all name one moment.
        # Three separate datetime.now() calls used to drift, and a run that
        # straddled midnight UTC put one date in the filename and another on
        # the cover.
        self.generated_at = generated_at or datetime.now(timezone.utc)
        self.styles      = getSampleStyleSheet()
        self._add_custom_styles()

    def _stamp(self, long_form: bool = False) -> str:
        """
        When this report was generated, to the minute, in UTC.

        An audit is evidence: "December 04, 2026" cannot distinguish two runs
        on the same day, and without a zone a reader cannot line the report up
        against the event log it came from. UTC rather than local time because
        the log timestamps are UTC too.
        """
        fmt = "%d %B %Y at %H:%M UTC" if long_form else "%d %b %Y %H:%M UTC"
        return self.generated_at.strftime(fmt)

    def _add_custom_styles(self):
        s = self.styles
        s.add(ParagraphStyle(
            name="CoverTitle", parent=s["Title"], fontSize=26, leading=30,
            textColor=colors.white, alignment=TA_CENTER, spaceAfter=0,
        ))
        s.add(ParagraphStyle(
            name="CoverSub", parent=s["Normal"], fontSize=11, leading=15,
            textColor=colors.white, alignment=TA_CENTER,
        ))
        s.add(ParagraphStyle(
            name="SectionHeader", parent=s["Heading2"], fontSize=15, leading=19,
            textColor=ACCENT, spaceBefore=4, spaceAfter=2,
        ))
        s.add(ParagraphStyle(
            name="Standfirst", parent=s["Normal"], fontSize=10, leading=14,
            textColor=SLATE, spaceAfter=10,
        ))
        s.add(ParagraphStyle(
            name="BodyText2", parent=s["Normal"], fontSize=10.5, leading=16,
            textColor=INK, spaceAfter=9, alignment=TA_JUSTIFY,
        ))
        s.add(ParagraphStyle(
            name="CalloutBody", parent=s["Normal"], fontSize=9.5, leading=14,
            textColor=INK,
        ))
        s.add(ParagraphStyle(
            name="CardTitle", parent=s["Normal"], fontSize=11, leading=14,
            textColor=INK, fontName="Helvetica-Bold", spaceAfter=3,
        ))
        s.add(ParagraphStyle(
            name="CardLabel", parent=s["Normal"], fontSize=7.5, leading=10,
            textColor=SLATE, fontName="Helvetica-Bold", spaceAfter=1,
        ))
        s.add(ParagraphStyle(
            name="CardBody", parent=s["Normal"], fontSize=9.5, leading=13.5,
            textColor=INK, spaceAfter=5,
        ))
        s.add(ParagraphStyle(
            name="Badge", parent=s["Normal"], fontSize=17, leading=20,
            textColor=colors.white, alignment=TA_CENTER,
            fontName="Helvetica-Bold",
        ))
        s.add(ParagraphStyle(
            name="RiskChip", parent=s["Normal"], fontSize=7.5, leading=10,
            textColor=colors.white, alignment=TA_CENTER,
            fontName="Helvetica-Bold",
        ))

    # ------------------------------------------------------------------
    # Page furniture
    # ------------------------------------------------------------------

    def _page_furniture(self, canvas, doc):
        """Footer on every page: page number plus a handling notice."""
        canvas.saveState()
        canvas.setStrokeColor(RULE)
        canvas.setLineWidth(0.5)
        canvas.line(inch, 0.78 * inch, letter[0] - inch, 0.78 * inch)
        canvas.setFont("Helvetica", 7.5)
        canvas.setFillColor(SLATE)
        canvas.drawString(
            inch, 0.60 * inch,
            "SecureForGood compliance audit - contains security findings, handle as confidential",
        )
        # The stamp repeats on every page because pages get printed, screenshot
        # and forwarded one at a time, and a page out of context should still
        # say which run it came from.
        canvas.drawRightString(
            letter[0] - inch, 0.60 * inch,
            "%s  |  Page %d" % (self._stamp(), doc.page),
        )
        canvas.restoreState()

    # ------------------------------------------------------------------
    # Graphics
    # ------------------------------------------------------------------

    def _compliance_dial(self, summary: dict, width=3.1 * inch, height=2.3 * inch) -> Drawing:
        """A doughnut of met / partial / gap with the headline figure in the hole."""
        d = Drawing(width, height)
        met, partial, gap = summary["met"], summary["partial"], summary["gap"]
        total = max(met + partial + gap, 1)

        pie = Pie()
        pie.x, pie.y = width / 2 - 0.78 * inch, height / 2 - 0.78 * inch
        pie.width = pie.height = 1.56 * inch
        pie.data = [met or 0.0001, partial or 0.0001, gap or 0.0001]
        pie.innerRadiusFraction = 0.62
        pie.slices.strokeWidth = 0
        pie.slices[0].fillColor = STATUS_COLORS["MET"]
        pie.slices[1].fillColor = STATUS_COLORS["PARTIAL"]
        pie.slices[2].fillColor = STATUS_COLORS["GAP"]
        d.add(pie)

        pct = summary["compliance_pct"]
        d.add(String(width / 2, height / 2 + 2, "%g%%" % pct,
                     fontName="Helvetica-Bold", fontSize=23, fillColor=INK,
                     textAnchor="middle"))
        d.add(String(width / 2, height / 2 - 14, "compliant",
                     fontName="Helvetica", fontSize=8.5, fillColor=SLATE,
                     textAnchor="middle"))
        d.add(String(width / 2, 4, "%d of %d controls in place" % (met, total),
                     fontName="Helvetica", fontSize=8, fillColor=SLATE,
                     textAnchor="middle"))
        return d

    def _status_legend(self) -> Table:
        """Colour key for the dial, as a small table so it sits beside it."""
        rows = []
        for key, label in (("MET", "In place"),
                           ("PARTIAL", "Partly in place"),
                           ("GAP", "No evidence found")):
            swatch = Drawing(10, 10)
            swatch.add(Rect(0, 1, 9, 9, fillColor=STATUS_COLORS[key],
                            strokeColor=None))
            rows.append([swatch, Paragraph(
                "<b>%s</b><br/>%s" % (key.title(), label), self.styles["CardLabel"])])
        t = Table(rows, colWidths=[0.22 * inch, 1.5 * inch])
        t.setStyle(TableStyle([
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ("LEFTPADDING", (0, 0), (-1, -1), 0),
        ]))
        return t

    def _family_chart(self, gap_report: dict, top_n=8) -> Drawing:
        """Which areas are weakest, as a horizontal bar chart of unmet counts."""
        counts = {}
        for g in gap_report["gaps"]:
            if g["status"] != "MET":
                counts.setdefault(family_of(g["control_id"]), 0)
                counts[family_of(g["control_id"])] += 1

        ranked = sorted(counts.items(), key=lambda kv: kv[1], reverse=True)[:top_n]
        ranked.reverse()   # the chart draws bottom-up

        width, height = 6.3 * inch, 0.32 * inch * max(len(ranked), 1) + 0.55 * inch
        d = Drawing(width, height)
        if not ranked:
            d.add(String(0, height / 2, "Nothing unmet.", fontSize=9, fillColor=SLATE))
            return d

        chart = HorizontalBarChart()
        chart.x, chart.y = 1.72 * inch, 0.3 * inch
        chart.width  = width - 2.1 * inch
        chart.height = height - 0.5 * inch
        chart.data = [[c for _, c in ranked]]
        chart.categoryAxis.categoryNames = [
            FAMILIES.get(code, (code, ""))[0] for code, _ in ranked
        ]
        chart.categoryAxis.labels.fontSize = 8
        chart.categoryAxis.labels.fillColor = INK
        chart.categoryAxis.labels.boxAnchor = "e"
        chart.categoryAxis.labels.dx = -4
        chart.categoryAxis.strokeColor = RULE
        chart.valueAxis.valueMin = 0
        chart.valueAxis.labels.fontSize = 7.5
        chart.valueAxis.labels.fillColor = SLATE
        chart.valueAxis.strokeColor = RULE
        chart.valueAxis.gridStrokeColor = RULE
        chart.valueAxis.gridStrokeWidth = 0.25
        chart.valueAxis.visibleGrid = True
        chart.bars[0].fillColor = ACCENT
        chart.bars[0].strokeColor = None
        chart.barWidth = 8
        chart.groupSpacing = 6
        d.add(chart)
        return d

    # ------------------------------------------------------------------
    # Blocks
    # ------------------------------------------------------------------

    def _callout(self, title: str, body_html: str) -> Table:
        """A tinted box used for the explainers."""
        inner = [
            [Paragraph(title, self.styles["CardTitle"])],
            [Paragraph(body_html, self.styles["CalloutBody"])],
        ]
        t = Table(inner, colWidths=[6.3 * inch])
        t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), WASH),
            ("BOX", (0, 0), (-1, -1), 0.5, RULE),
            ("LEFTPADDING", (0, 0), (-1, -1), 12),
            ("RIGHTPADDING", (0, 0), (-1, -1), 12),
            ("TOPPADDING", (0, 0), (0, 0), 10),
            ("BOTTOMPADDING", (0, -1), (-1, -1), 11),
        ]))
        return t

    def _priority_card(self, rank: int, gap: dict, why: str) -> KeepTogether:
        """One action, as a card: rank badge, what it is, why it matters, what to do."""
        risk_colour = RISK_COLORS.get(gap["risk_level"], SLATE)

        badge = Table(
            [[Paragraph(str(rank), self.styles["Badge"])],
             [Paragraph(gap["risk_level"], self.styles["RiskChip"])],
             [Paragraph("risk %s" % gap["risk_score"], self.styles["RiskChip"])]],
            colWidths=[0.62 * inch],
            rowHeights=[0.34 * inch, 0.17 * inch, 0.17 * inch],
        )
        badge.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), risk_colour),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("LEFTPADDING", (0, 0), (-1, -1), 2),
            ("RIGHTPADDING", (0, 0), (-1, -1), 2),
            ("TOPPADDING", (0, 0), (0, 0), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 0),
        ]))

        content = [Paragraph(
            "%s <font size=8 color='#44576B'>(%s)</font>"
            % (gap.get("title") or gap["control_id"], gap["control_id"]),
            self.styles["CardTitle"])]
        if why:
            content.append(Paragraph("WHY THIS MATTERS", self.styles["CardLabel"]))
            content.append(Paragraph(why, self.styles["CardBody"]))
        content.append(Paragraph("WHAT TO DO", self.styles["CardLabel"]))
        content.append(Paragraph(gap.get("recommendation", ""), self.styles["CardBody"]))

        card = Table([[badge, content]], colWidths=[0.62 * inch, 5.68 * inch])
        card.setStyle(TableStyle([
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (1, 0), (1, 0), 11),
            ("RIGHTPADDING", (0, 0), (-1, -1), 0),
            ("TOPPADDING", (0, 0), (-1, -1), 0),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 0),
            ("LINEBELOW", (0, 0), (-1, -1), 0.5, RULE),
        ]))
        return KeepTogether([card, Spacer(1, 0.14 * inch)])

    def _family_table(self, gap_report: dict) -> Table:
        """Per-family compliance, so a reader can see where the holes cluster."""
        stats = {}
        for g in gap_report["gaps"]:
            code = family_of(g["control_id"])
            s = stats.setdefault(code, {"met": 0, "total": 0})
            s["total"] += 1
            if g["status"] == "MET":
                s["met"] += 1

        head = ParagraphStyle(name="FamHead", parent=self.styles["Normal"],
                              fontSize=8.5, leading=11, textColor=colors.white,
                              fontName="Helvetica-Bold")
        cell = ParagraphStyle(name="FamCell", parent=self.styles["Normal"],
                              fontSize=8.5, leading=11.5, textColor=INK)

        rows = [[Paragraph(h, head) for h in
                 ("Area", "What it covers", "In place", "Required", "%")]]
        body_rows = []
        for code, s in sorted(stats.items(),
                              key=lambda kv: (kv[1]["met"] / kv[1]["total"], -kv[1]["total"])):
            name, blurb = FAMILIES.get(code, (code, ""))
            pct = 100.0 * s["met"] / s["total"]
            body_rows.append((pct, [
                # Code inline rather than on a second line: all 20 families have
                # to fit on one page, and a two-line first column spills one row
                # onto a page of its own.
                Paragraph("<font color='#44576B'>%s</font>&nbsp; <b>%s</b>"
                          % (code, name), cell),
                Paragraph(blurb, cell),
                Paragraph(str(s["met"]), cell),
                Paragraph(str(s["total"]), cell),
                Paragraph("%.0f%%" % pct, cell),
            ]))
        rows.extend(r for _, r in body_rows)

        t = Table(rows, colWidths=[2.0 * inch, 2.3 * inch, 0.6 * inch,
                                   0.68 * inch, 0.52 * inch], repeatRows=1)
        style = [
            ("BACKGROUND", (0, 0), (-1, 0), ACCENT),
            ("GRID", (0, 0), (-1, -1), 0.4, RULE),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("ALIGN", (2, 0), (-1, -1), "CENTER"),
            ("LEFTPADDING", (0, 0), (-1, -1), 6),
            ("RIGHTPADDING", (0, 0), (-1, -1), 6),
            ("TOPPADDING", (0, 0), (-1, -1), 3.5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 3.5),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, WASH]),
        ]
        for i, (pct, _) in enumerate(body_rows, start=1):
            tint = (STATUS_COLORS["GAP"] if pct == 0
                    else STATUS_COLORS["PARTIAL"] if pct < 50
                    else STATUS_COLORS["MET"])
            style.append(("TEXTCOLOR", (4, i), (4, i), tint))
            style.append(("FONTNAME", (4, i), (4, i), "Helvetica-Bold"))
        t.setStyle(TableStyle(style))
        return t

    def _gap_table(self, gap_report: dict) -> Table:
        cell = ParagraphStyle(name="GapCell", parent=self.styles["Normal"],
                              fontSize=8, leading=10.5, textColor=INK)
        head = ParagraphStyle(name="GapHead", parent=cell,
                              textColor=colors.white, fontName="Helvetica-Bold")

        rows = [[Paragraph(h, head) for h in
                 ("Control", "Title", "Status", "Confidence", "Risk", "Level")]]
        levels = []
        for g in gap_report["gaps"]:
            if g["status"] == "MET":
                continue
            rows.append([
                Paragraph(g["control_id"], cell),
                Paragraph(g.get("title") or "", cell),
                Paragraph(g["status"], cell),
                Paragraph("%.0f%%" % (g["confidence"] * 100), cell),
                Paragraph(str(g["risk_score"]), cell),
                Paragraph(g["risk_level"], cell),
            ])
            levels.append(g["risk_level"])

        t = Table(rows, colWidths=[0.72 * inch, 2.56 * inch, 0.62 * inch,
                                   0.78 * inch, 0.52 * inch, 0.7 * inch],
                  repeatRows=1)
        style = [
            ("BACKGROUND", (0, 0), (-1, 0), ACCENT),
            ("GRID", (0, 0), (-1, -1), 0.4, RULE),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 5),
            ("RIGHTPADDING", (0, 0), (-1, -1), 5),
            ("TOPPADDING", (0, 0), (-1, -1), 3.5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 3.5),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, WASH]),
        ]
        for i, level in enumerate(levels, start=1):
            colour = RISK_COLORS.get(level)
            if colour is not None:
                style.append(("BACKGROUND", (5, i), (5, i), colour))
                style.append(("TEXTCOLOR", (5, i), (5, i), colors.white))
        t.setStyle(TableStyle(style))
        return t

    def _glossary(self) -> Table:
        cell = ParagraphStyle(name="GlossCell", parent=self.styles["Normal"],
                              fontSize=9, leading=13, textColor=INK)
        terms = [
            ("Control",
             "One specific security requirement, such as locking an account after "
             "repeated failed sign-ins. NIST SP 800-53 defines over a thousand of them."),
            ("Baseline",
             "The subset of controls expected of an organization at a given "
             "sensitivity level - low, moderate or high. This audit used the "
             "moderate baseline unless the cover says otherwise."),
            ("Control ID",
             "The reference, such as AC-7. The letters are the area (AC is Access "
             "Control) and the number is the specific requirement within it."),
            ("Status",
             "In place means the scan found evidence the control is working. Partly "
             "in place means weak or incomplete evidence. No evidence found means "
             "exactly that - it is not proof the control is absent, but it cannot be "
             "shown to be present."),
            ("Confidence",
             "How certain the analysis is that the evidence really does satisfy the "
             "control. Below 70% the control is reported as only partly in place."),
            ("Risk score",
             "Severity from 0 to 10, in the style of CVSS, combining how exposed the "
             "weakness is with how much damage it would allow. It sets the order of "
             "the priority list."),
        ]
        rows = [[Paragraph("<b>%s</b>" % term, cell), Paragraph(text, cell)]
                for term, text in terms]
        t = Table(rows, colWidths=[1.1 * inch, 5.2 * inch])
        t.setStyle(TableStyle([
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 0),
            ("RIGHTPADDING", (0, 0), (-1, -1), 8),
            ("TOPPADDING", (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ("LINEBELOW", (0, 0), (-1, -2), 0.4, RULE),
        ]))
        return t

    # ------------------------------------------------------------------
    # Document
    # ------------------------------------------------------------------

    def build(self, gap_report: dict, executive_summary: str,
              explanations: dict | None = None) -> str:
        explanations = explanations or {}
        doc = SimpleDocTemplate(
            self.output_path, pagesize=letter,
            rightMargin=inch, leftMargin=inch,
            topMargin=0.9 * inch, bottomMargin=inch,
            title="SecureForGood Compliance Audit Report",
            author="SecureForGood",
        )
        styles = self.styles
        story  = []
        now    = self._stamp(long_form=True)
        summary = gap_report["summary"]
        baseline = gap_report["baseline"].upper()

        # -- Cover ------------------------------------------------------
        band = Table(
            [[Paragraph("Security Compliance Audit", styles["CoverTitle"])],
             [Paragraph(
                 "Measured against NIST SP 800-53 Rev 5, %s baseline" % baseline,
                 styles["CoverSub"])]],
            colWidths=[6.3 * inch],
        )
        band.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), ACCENT),
            ("TOPPADDING", (0, 0), (0, 0), 26),
            ("BOTTOMPADDING", (0, -1), (-1, -1), 26),
            ("LEFTPADDING", (0, 0), (-1, -1), 24),
            ("RIGHTPADDING", (0, 0), (-1, -1), 24),
        ]))
        story.append(band)
        story.append(Spacer(1, 0.34 * inch))

        headline = Table(
            [[self._compliance_dial(summary), self._status_legend()]],
            colWidths=[3.3 * inch, 3.0 * inch],
        )
        headline.setStyle(TableStyle([
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("LEFTPADDING", (0, 0), (-1, -1), 0),
        ]))
        story.append(headline)
        story.append(Spacer(1, 0.26 * inch))

        story.append(self._callout(
            "What this report is",
            "An independent check of this organization's systems against %d security "
            "requirements that funders, regulators and insurers increasingly expect. "
            "It was produced automatically: the systems were scanned, each finding was "
            "matched to the requirements it speaks to, and the gaps were ranked by how "
            "much damage they could allow.<br/><br/>"
            "<b>A low score is the normal starting point.</b> It does not mean anything "
            "has gone wrong. It means most of these safeguards have not been set up yet, "
            "which is what happens when no one has had the time or the budget to do it. "
            "The priority list is the point of the document: ten things, in order, most "
            "of which are settings changes rather than purchases."
            % gap_report["total_required"],
        ))
        story.append(Spacer(1, 0.2 * inch))
        story.append(Paragraph(
            "Generated %s &nbsp;|&nbsp; %d requirements assessed &nbsp;|&nbsp; "
            "%d in place, %d partly, %d without evidence"
            % (now, gap_report["total_required"], summary["met"],
               summary["partial"], summary["gap"]),
            styles["Standfirst"]))

        # -- Executive summary ------------------------------------------
        story.append(PageBreak())
        story.append(Paragraph("Executive Summary", styles["SectionHeader"]))
        story.append(Paragraph(
            "Written for readers with no technical background.", styles["Standfirst"]))
        for para in executive_summary.split("\n\n"):
            if para.strip():
                story.append(Paragraph(para.strip(), styles["BodyText2"]))
        story.append(Spacer(1, 0.12 * inch))

        story.append(self._callout(
            "How to read this report",
            "Each requirement comes out as <b>in place</b>, <b>partly in place</b> or "
            "<b>no evidence found</b>. That last one is the honest wording: the scan "
            "could not find proof the safeguard exists, which is not the same as proving "
            "it is absent - but to a funder or an auditor, unprovable and absent look "
            "identical.<br/><br/>"
            "Every gap carries a <b>risk score</b> from 0 to 10, combining how exposed "
            "the weakness leaves you with how much damage it would allow. The priority "
            "list is sorted by that score, so working top to bottom removes the most "
            "danger per hour spent. Full definitions are in the glossary at the end."
        ))

        # -- At a glance -------------------------------------------------
        story.append(PageBreak())
        story.append(Paragraph("Where the weaknesses are", styles["SectionHeader"]))
        story.append(Paragraph(
            "The areas with the most unmet requirements, worst first. A whole area "
            "sitting at zero usually means a policy was never written down, rather "
            "than many separate technical failures.", styles["Standfirst"]))
        story.append(self._family_chart(gap_report))
        story.append(Spacer(1, 0.22 * inch))

        # -- Priority actions --------------------------------------------
        priorities = gap_report.get("priorities") or []
        if priorities:
            story.append(Paragraph("What to fix first", styles["SectionHeader"]))
            story.append(Paragraph(
                "Ten actions in order of risk removed. The number on the left is the "
                "order to work in; the colour is how serious it is.",
                styles["Standfirst"]))
            for i, gap in enumerate(priorities, start=1):
                story.append(self._priority_card(
                    i, gap, explanations.get(gap["control_id"].upper(), "")))

        # -- By control family -------------------------------------------
        story.append(PageBreak())
        story.append(Paragraph("Compliance by area", styles["SectionHeader"]))
        story.append(Paragraph(
            "Every area of the baseline, weakest first.", styles["Standfirst"]))
        story.append(self._family_table(gap_report))

        # -- Full detail ---------------------------------------------------
        story.append(PageBreak())
        story.append(Paragraph("Full detail: every unmet requirement",
                               styles["SectionHeader"]))
        story.append(Paragraph(
            "For technical readers. Controls already in place are omitted; they are "
            "listed in full in the JSON report that accompanies this document.",
            styles["Standfirst"]))
        story.append(self._gap_table(gap_report))

        # -- Glossary --------------------------------------------------------
        story.append(PageBreak())
        story.append(Paragraph("Glossary", styles["SectionHeader"]))
        story.append(Paragraph(
            "The vocabulary used above, in plain terms.", styles["Standfirst"]))
        story.append(self._glossary())
        story.append(Spacer(1, 0.2 * inch))
        story.append(HRFlowable(width="100%", thickness=0.5, color=RULE))
        story.append(Spacer(1, 0.1 * inch))
        story.append(Paragraph(
            "NIST SP 800-53 Rev 5 is published by the US National Institute of "
            "Standards and Technology and is in the public domain. This report is "
            "generated automatically and is not a substitute for a professional audit "
            "where one is formally required.",
            styles["Standfirst"]))

        doc.build(story, onFirstPage=self._page_furniture,
                  onLaterPages=self._page_furniture)
        return self.output_path


# ---------------------------------------------------------------------------
# Report generator (orchestrates JSON + PDF)
# ---------------------------------------------------------------------------

class ReportGenerator:

    def __init__(self, gaps_path: str = "data/gaps.json", output_dir: str = "reports/",
                 client=None):
        self.gaps_path  = gaps_path
        self.client     = client
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)

    def generate(self) -> dict:
        with open(self.gaps_path) as f:
            gap_report = json.load(f)

        # One clock reading for the whole report: filename, JSON and PDF.
        generated_at = datetime.now(timezone.utc)
        timestamp    = generated_at.strftime("%Y%m%d_%H%M%S")

        # Distinct from the gap report's own 'generated_at', which records when
        # the analysis ran. Re-rendering a report from stored gaps is allowed,
        # and then the two differ - so both are kept.
        gap_report["report_generated_at"] = generated_at.isoformat()

        # Write structured JSON report
        json_path = self.output_dir / f"audit_report_{timestamp}.json"
        with open(json_path, "w") as f:
            json.dump(gap_report, f, indent=2)
        print(f"[+] JSON report written to {json_path}")

        writer = NarrativeWriter(client=self.client)
        print("[*] Generating executive summary (%s)..." % writer.describe())
        summary = writer.write_executive_summary(gap_report)

        print("[*] Explaining the priority actions...")
        explanations = writer.write_priority_explanations(gap_report)
        print("[+] %d of %d priorities explained."
              % (len(explanations), len(gap_report.get("priorities") or [])))

        pdf_path = self.output_dir / f"audit_report_{timestamp}.pdf"
        builder  = PDFBuilder(str(pdf_path), generated_at=generated_at)
        builder.build(gap_report, summary, explanations)
        print(f"[+] PDF report written to {pdf_path}")

        return {"json": str(json_path), "pdf": str(pdf_path)}


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(description="SecureForGood - Report Generator")
    parser.add_argument("--input",  type=str, default="data/gaps.json", help="Gap analysis JSON from Phase 4")
    parser.add_argument("--output", type=str, default="reports/",       help="Output directory")
    parser.add_argument("--provider", type=str, default=None,
                        help="Override LLM_PROVIDER for this run (anthropic, groq, gemini, ...)")
    parser.add_argument("--model", type=str, default=None,
                        help="Override the provider's default model")
    args = parser.parse_args()

    client = None
    if args.provider or args.model:
        import sys
        sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
        from phase3.llm_client import LLMClient
        client = LLMClient(provider=args.provider, model=args.model)

    generator = ReportGenerator(gaps_path=args.input, output_dir=args.output, client=client)
    paths     = generator.generate()
    print(f"[+] Done. Reports at: {paths}")


if __name__ == "__main__":
    main()
