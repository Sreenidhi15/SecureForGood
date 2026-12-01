"""Phase 4 - gap analysis against the NIST baselines."""

import pytest

from phase3.offline_mapper import map_finding_offline
from phase4.baseline_profiles import BASELINES, LOW_BASELINE, MODERATE_BASELINE
from phase4.gap_analyzer import GapAnalyzer, CONFIDENCE_THRESHOLD


@pytest.fixture
def mapped(sample_findings):
    return [map_finding_offline(f) for f in sample_findings]


def test_rejects_unknown_baseline():
    with pytest.raises(ValueError):
        GapAnalyzer(baseline="ultra")


def test_moderate_baseline_contains_low_baseline():
    assert LOW_BASELINE <= MODERATE_BASELINE


@pytest.mark.parametrize("baseline", sorted(BASELINES))
def test_report_covers_every_required_control(mapped, baseline):
    report = GapAnalyzer(baseline=baseline).analyze(mapped)
    assert report["total_required"] == len(BASELINES[baseline])
    assert len(report["gaps"]) == len(BASELINES[baseline])
    assert {g["control_id"] for g in report["gaps"]} == BASELINES[baseline]


def test_summary_counts_add_up(mapped):
    report = GapAnalyzer(baseline="moderate").analyze(mapped)
    s = report["summary"]
    assert s["met"] + s["partial"] + s["gap"] == len(report["gaps"])
    assert 0 <= s["compliance_pct"] <= 100


def test_status_follows_confidence_threshold(mapped):
    report = GapAnalyzer(baseline="moderate").analyze(mapped)
    for gap in report["gaps"]:
        if gap["confidence"] >= CONFIDENCE_THRESHOLD:
            assert gap["status"] == "MET"
        elif gap["confidence"] > 0:
            assert gap["status"] == "PARTIAL"
        else:
            assert gap["status"] == "GAP"
            assert gap["evidence"] == []


def test_evidence_links_back_to_findings(mapped):
    report = GapAnalyzer(baseline="moderate").analyze(mapped)
    known_ids = {m["finding_id"] for m in mapped}
    for gap in report["gaps"]:
        assert set(gap["evidence"]) <= known_ids
        if gap["status"] != "GAP":
            assert gap["evidence"], f"{gap['control_id']} has a status but no evidence"


def test_every_gap_carries_a_recommendation(mapped):
    report = GapAnalyzer(baseline="moderate").analyze(mapped)
    for gap in report["gaps"]:
        assert isinstance(gap["recommendation"], str)
        assert len(gap["recommendation"]) > 20


def test_priorities_are_unmet_controls_worst_first(mapped):
    report = GapAnalyzer(baseline="moderate").analyze(mapped)
    priorities = report["priorities"]
    assert priorities
    assert all(p["status"] != "MET" for p in priorities)
    scores = [p["risk_score"] for p in priorities]
    assert scores == sorted(scores, reverse=True)


def test_priorities_prefer_controls_with_specific_advice(mapped):
    from phase4.remediation import CONTROL_GUIDANCE

    report = GapAnalyzer(baseline="moderate").analyze(mapped)
    top_score = report["priorities"][0]["risk_score"]
    tied = [p for p in report["priorities"] if p["risk_score"] == top_score]
    specific = [p for p in tied if p["control_id"] in CONTROL_GUIDANCE]
    generic = [p for p in tied if p["control_id"] not in CONTROL_GUIDANCE]
    if specific and generic:
        assert tied.index(specific[-1]) < tied.index(generic[0])


def test_no_findings_means_everything_is_a_gap():
    report = GapAnalyzer(baseline="low").analyze([])
    assert report["summary"]["met"] == 0
    assert report["summary"]["gap"] == report["total_required"]
    assert report["summary"]["compliance_pct"] == 0


def test_report_is_json_serializable(mapped):
    import json
    report = GapAnalyzer(baseline="moderate").analyze(mapped)
    assert json.loads(json.dumps(report)) == report


# ---------------------------------------------------------------------------
# Optional Phase 1 catalog enrichment
# ---------------------------------------------------------------------------

def test_catalog_titles_can_be_disabled(mapped):
    report = GapAnalyzer(baseline="low", use_catalog=False).analyze(mapped)
    assert report["catalog_titles"] is False
    assert all(gap["title"] == "" for gap in report["gaps"])


def test_catalog_titles_are_used_when_the_database_exists(mapped):
    """Phase 1 is optional, so this only asserts when the catalog is built."""
    from pathlib import Path
    from phase1.nist_parser import DB_PATH

    if not Path(DB_PATH).exists():
        pytest.skip("NIST catalog not built (run: python phase1/nist_parser.py --refresh)")

    report = GapAnalyzer(baseline="low").analyze(mapped)
    assert report["catalog_titles"] is True
    titles = {g["control_id"]: g["title"] for g in report["gaps"]}
    assert titles["AC-7"] == "Unsuccessful Logon Attempts"
    assert all(titles[c] for c in ("AC-2", "AU-6", "SI-4"))
