"""
Phases 2 -> 6 end to end, with a stubbed model.

This is the test that proves the project works: it runs the whole pipeline in
a temporary directory, with no API key and no network, and checks that both
reports come out - the JSON for technical teams and the PDF for directors.
"""

import base64
import json
import re
import zlib
from datetime import datetime, timedelta, timezone

import pytest

from phase5 import orchestrator
from phase6.report_generator import NarrativeWriter
from tests.conftest import StubLLM


@pytest.fixture
def pipeline_run(tmp_path, monkeypatch, stub_llm):
    """Run the full pipeline against the stub, inside a throwaway directory."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.setattr(orchestrator, "DATA_DIR", tmp_path / "data")
    results = orchestrator.run_pipeline(
        baseline="moderate", output_dir="reports", client=stub_llm
    )
    return tmp_path, results, stub_llm


# ---------------------------------------------------------------------------
# The run itself
# ---------------------------------------------------------------------------

def test_pipeline_runs_all_six_steps(pipeline_run):
    _, results, _ = pipeline_run
    assert len(results) == 6
    assert all(message for message in results.values())


def test_pipeline_writes_intermediate_artifacts(pipeline_run):
    tmp_path, _, _ = pipeline_run
    for name in ("findings_evtlog.json", "findings_ad.json", "findings.json",
                 "mapped.json", "gaps.json"):
        assert (tmp_path / "data" / name).exists(), f"missing {name}"


def test_the_model_mapped_every_finding_and_wrote_the_summary(pipeline_run):
    tmp_path, _, stub = pipeline_run
    findings = json.loads((tmp_path / "data" / "findings.json").read_text())

    mapping_calls = [c for c in stub.calls if "mapped_controls" in c["user"]]
    summary_calls = [c for c in stub.calls if "executive summary" in c["user"].lower()]

    assert len(mapping_calls) == len(findings), "one model call per finding"
    assert len(summary_calls) == 1, "one model call for the executive summary"


def test_pipeline_needs_no_api_key(pipeline_run):
    import os
    assert os.getenv("ANTHROPIC_API_KEY") is None
    assert os.getenv("OPENAI_API_KEY") is None


# ---------------------------------------------------------------------------
# The two reports
# ---------------------------------------------------------------------------

def test_both_report_formats_are_produced(pipeline_run):
    tmp_path, _, _ = pipeline_run
    reports = tmp_path / "reports"
    assert len(list(reports.glob("audit_report_*.json"))) == 1
    assert len(list(reports.glob("audit_report_*.pdf"))) == 1


def test_the_pdf_is_a_real_pdf(pipeline_run):
    tmp_path, _, _ = pipeline_run
    pdf = next((tmp_path / "reports").glob("audit_report_*.pdf")).read_bytes()
    assert pdf.startswith(b"%PDF-")
    assert len(pdf) > 2000


def test_the_json_report_has_the_numbers_a_reader_needs(pipeline_run):
    tmp_path, _, _ = pipeline_run
    report = json.loads(next((tmp_path / "reports").glob("audit_report_*.json")).read_text())

    assert report["baseline"] == "moderate"
    assert report["summary"]["met"] + report["summary"]["partial"] + report["summary"]["gap"] \
        == report["total_required"]
    assert report["priorities"]
    assert report["summary"]["met"] > 0, "the mapped findings should satisfy some controls"


def test_the_two_reports_describe_the_same_audit(pipeline_run):
    """The PDF is rendered from the same gap report the JSON contains."""
    tmp_path, _, _ = pipeline_run
    reports = tmp_path / "reports"
    json_path = next(reports.glob("audit_report_*.json"))
    pdf_path = next(reports.glob("audit_report_*.pdf"))
    assert json_path.stem == pdf_path.stem

    report = json.loads(json_path.read_text())
    gaps = json.loads((tmp_path / "data" / "gaps.json").read_text())
    assert report["summary"] == gaps["summary"]


# ---------------------------------------------------------------------------
# When the report was generated
# ---------------------------------------------------------------------------
# An audit is evidence, so it has to say which moment it describes, and every
# place naming that moment has to name the same one. The filename, the JSON
# field, the cover and the page footers used to come from separate clock
# readings, and a run crossing midnight UTC disagreed with itself about the
# date.

_STAMP = re.compile(r"\d{2} \w+ \d{4}(?: at)? \d{2}:\d{2} UTC")


def _pdf_text(path) -> str:
    """
    The text actually drawn into the PDF.

    Decoded by hand rather than with a PDF library, so the suite keeps its only
    dependency on ReportLab - the thing under test.
    """
    out = []
    for match in re.finditer(rb"stream\r?\n(.*?)endstream", path.read_bytes(), re.S):
        try:
            out.append(zlib.decompress(
                base64.a85decode(match.group(1).strip(), adobe=True)
            ).decode("latin-1"))
        except Exception:        # not every stream is text - images are not
            continue
    return "".join(out)


def test_the_json_report_records_when_it_was_generated(pipeline_run):
    tmp_path, _, _ = pipeline_run
    report = json.loads(next((tmp_path / "reports").glob("audit_report_*.json")).read_text())

    stamped = datetime.fromisoformat(report["report_generated_at"])
    assert stamped.tzinfo is not None, "a bare local time cannot be lined up with a log"
    assert abs(datetime.now(timezone.utc) - stamped) < timedelta(minutes=5)


def test_the_filename_and_the_json_agree_on_the_moment(pipeline_run):
    tmp_path, _, _ = pipeline_run
    json_path = next((tmp_path / "reports").glob("audit_report_*.json"))

    stamped = datetime.fromisoformat(json.loads(json_path.read_text())["report_generated_at"])
    assert json_path.stem.endswith(stamped.strftime("%Y%m%d_%H%M%S"))


def test_the_analysis_time_is_kept_alongside_the_report_time(pipeline_run):
    """Re-rendering a report from stored gaps makes the two differ."""
    tmp_path, _, _ = pipeline_run
    report = json.loads(next((tmp_path / "reports").glob("audit_report_*.json")).read_text())
    assert "generated_at" in report
    assert "report_generated_at" in report


def test_every_page_carries_the_generation_stamp(pipeline_run):
    """A page gets printed and forwarded alone, and must still identify its run."""
    tmp_path, _, _ = pipeline_run
    pdf_path = next((tmp_path / "reports").glob("audit_report_*.pdf"))

    pages = len(re.findall(rb"/Type\s*/Page[^s]", pdf_path.read_bytes()))
    assert pages > 1

    # Spacing-tolerant: the footer is drawn as one string, and how wide the
    # separator is set is a styling choice the test should not pin down.
    footers = re.findall(r"UTC\s*\|\s*Page \d+", _pdf_text(pdf_path))
    assert len(footers) == pages


def test_the_cover_and_the_footer_name_the_same_moment(pipeline_run):
    tmp_path, _, _ = pipeline_run
    pdf_path = next((tmp_path / "reports").glob("audit_report_*.pdf"))

    found = set(_STAMP.findall(_pdf_text(pdf_path)))
    assert found, "no generation stamp was drawn into the PDF at all"

    # Two spellings are expected - "04 December 2026 at 03:17 UTC" on the cover
    # and "04 Dec 2026 03:17 UTC" in the footer - but only one clock time.
    times = {stamp.split()[-2] for stamp in found}
    assert len(times) == 1, "the cover and the footer disagree: %s" % sorted(found)


# ---------------------------------------------------------------------------
# The narrative writer
# ---------------------------------------------------------------------------

def test_summary_prompt_includes_the_priorities_the_model_must_explain():
    stub = StubLLM()
    gap_report = {
        "baseline": "moderate",
        "total_required": 100,
        "summary": {"met": 8, "partial": 2, "gap": 90, "compliance_pct": 8.0},
        "priorities": [{
            "control_id": "AC-7", "title": "Unsuccessful Logon Attempts",
            "risk_level": "HIGH", "risk_score": 8.6, "status": "GAP",
            "recommendation": "Lock an account after five failed attempts.",
        }],
        "gaps": [],
    }
    NarrativeWriter(client=stub).write_executive_summary(gap_report)

    prompt = stub.calls[0]["user"]
    assert "AC-7" in prompt
    assert "8.0%" in prompt
    assert "Lock an account after five failed attempts." in prompt


def test_summary_system_prompt_targets_non_technical_readers():
    stub = StubLLM()
    NarrativeWriter(client=stub).write_executive_summary({
        "baseline": "low", "total_required": 1,
        "summary": {"met": 0, "partial": 0, "gap": 1, "compliance_pct": 0.0},
        "priorities": [], "gaps": [],
    })
    system = stub.calls[0]["system"]
    assert "no technical background" in system
    assert "three paragraphs" in system


def test_an_empty_summary_is_an_error_not_a_blank_report():
    with pytest.raises(RuntimeError):
        NarrativeWriter(client=StubLLM(response="   ")).write_executive_summary({
            "baseline": "low", "total_required": 1,
            "summary": {"met": 0, "partial": 0, "gap": 1, "compliance_pct": 0.0},
            "priorities": [], "gaps": [],
        })


def test_a_provider_failure_surfaces_rather_than_producing_a_half_report():
    writer = NarrativeWriter(client=StubLLM(fail_with=RuntimeError("429 rate limited")))
    with pytest.raises(RuntimeError, match="429"):
        writer.write_executive_summary({
            "baseline": "low", "total_required": 1,
            "summary": {"met": 0, "partial": 0, "gap": 1, "compliance_pct": 0.0},
            "priorities": [], "gaps": [],
        })


# ---------------------------------------------------------------------------
# Auditing a synthetic organization instead of scanning
# ---------------------------------------------------------------------------

@pytest.fixture
def generated_run(tmp_path, monkeypatch, stub_llm):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(orchestrator, "DATA_DIR", tmp_path / "data")
    results = orchestrator.run_pipeline(
        baseline="moderate", output_dir="reports", client=stub_llm,
        profile="clinic", seed=42,
    )
    return tmp_path, results, stub_llm


def test_a_generated_audit_is_four_steps_not_six(generated_run):
    """Generating replaces both scans and the merge."""
    _, results, _ = generated_run
    assert len(results) == 4
    assert any("Generate" in label for label in results)


def test_a_generated_audit_produces_both_reports(generated_run):
    tmp_path, _, _ = generated_run
    reports = tmp_path / "reports"
    assert len(list(reports.glob("audit_report_*.json"))) == 1
    pdf = next(reports.glob("audit_report_*.pdf")).read_bytes()
    assert pdf.startswith(b"%PDF-")


def test_the_model_mapped_the_generated_findings(generated_run):
    tmp_path, _, stub = generated_run
    findings = json.loads((tmp_path / "data" / "findings.json").read_text())
    assert len(findings) == 12, "the clinic profile generates 12 findings"
    mapping_calls = [c for c in stub.calls if "mapped_controls" in c["user"]]
    assert len(mapping_calls) == len(findings)


def test_a_generated_audit_needs_no_windows_dependency(generated_run):
    """No pywin32, no ldap3, no domain controller - that is the whole point."""
    tmp_path, _, _ = generated_run
    assert not (tmp_path / "data" / "findings_evtlog.json").exists()
    assert not (tmp_path / "data" / "findings_ad.json").exists()
