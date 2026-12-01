"""
Phases 2 -> 6 end to end, offline.

This is the test that proves the project actually works: it runs the whole
pipeline in a temporary directory with no API key and no network, and checks
that a real JSON report and a real PDF come out the other end.
"""

import json
import os

import pytest

from phase5 import orchestrator
from phase6.report_generator import NarrativeWriter


@pytest.fixture
def pipeline_run(tmp_path, monkeypatch):
    """Run the full offline pipeline inside a throwaway directory."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.setattr(orchestrator, "DATA_DIR", tmp_path / "data")
    results = orchestrator.run_offline_pipeline(baseline="moderate", output_dir="reports")
    return tmp_path, results


def test_pipeline_runs_all_six_steps(pipeline_run):
    _, results = pipeline_run
    assert len(results) == 6
    assert all(message for message in results.values())


def test_pipeline_writes_intermediate_artifacts(pipeline_run):
    tmp_path, _ = pipeline_run
    for name in ("findings_evtlog.json", "findings_ad.json", "findings.json",
                 "mapped.json", "gaps.json"):
        assert (tmp_path / "data" / name).exists(), f"missing {name}"


def test_pipeline_produces_a_json_report_and_a_pdf(pipeline_run):
    tmp_path, _ = pipeline_run
    reports = tmp_path / "reports"
    json_reports = list(reports.glob("audit_report_*.json"))
    pdf_reports = list(reports.glob("audit_report_*.pdf"))
    assert len(json_reports) == 1
    assert len(pdf_reports) == 1

    # A real PDF, not an empty file.
    pdf_bytes = pdf_reports[0].read_bytes()
    assert pdf_bytes.startswith(b"%PDF-")
    assert len(pdf_bytes) > 2000


def test_final_report_has_the_numbers_a_reader_needs(pipeline_run):
    tmp_path, _ = pipeline_run
    report = json.loads(next((tmp_path / "reports").glob("audit_report_*.json")).read_text())

    assert report["baseline"] == "moderate"
    assert report["summary"]["met"] + report["summary"]["partial"] + report["summary"]["gap"] \
        == report["total_required"]
    assert report["priorities"]
    assert report["summary"]["met"] > 0, "mock findings should satisfy at least one control"


def test_pipeline_needs_no_api_key(pipeline_run):
    assert os.getenv("OPENAI_API_KEY") is None


def test_offline_summary_is_three_plain_english_paragraphs():
    gap_report = {
        "baseline": "moderate",
        "total_required": 100,
        "summary": {"met": 8, "partial": 2, "gap": 90, "compliance_pct": 8.0},
        "priorities": [{
            "control_id": "AC-7", "risk_level": "HIGH", "risk_score": 8.6,
            "status": "GAP", "recommendation": "Lock an account after five failed attempts.",
        }],
        "gaps": [],
    }
    text = NarrativeWriter(offline=True).write_executive_summary(gap_report)
    paragraphs = text.split("\n\n")
    assert len(paragraphs) == 3
    assert "AC-7" in text
    assert "8.0 percent" in text


def test_narrative_writer_refuses_online_mode_without_a_key(monkeypatch):
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    with pytest.raises(EnvironmentError):
        NarrativeWriter(offline=False)
