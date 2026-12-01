"""Phase 4 - risk scoring behaviour."""

import pytest

from phase4.risk_scorer import score_gap, FAMILY_IMPACT, RISK_LEVELS


def test_score_is_within_cvss_range():
    for status in ("GAP", "PARTIAL", "MET"):
        for control in ("AC-7", "SI-2", "PE-3", "ZZ-99"):
            score, _ = score_gap(status, control)
            assert 0.0 <= score <= 10.0


def test_gap_scores_higher_than_partial_and_met():
    gap, _ = score_gap("GAP", "AC-7")
    partial, _ = score_gap("PARTIAL", "AC-7")
    met, _ = score_gap("MET", "AC-7")
    assert gap > partial > met


def test_high_impact_family_outranks_low_impact_family():
    access_control, _ = score_gap("GAP", "AC-7")
    planning, _ = score_gap("GAP", "PL-2")
    assert access_control > planning


def test_unknown_family_uses_default_impact():
    score, _ = score_gap("GAP", "ZZ-1")
    assert score == pytest.approx(round(0.60 * 0.95 * 10, 1))


def test_unknown_status_scores_zero():
    score, level = score_gap("NOT-A-STATUS", "AC-7")
    assert score == 0.0
    assert level == "LOW"


@pytest.mark.parametrize("status,control,expected_score,expected_level", [
    ("GAP",     "AC-7", 8.6, "HIGH"),    # 0.90 * 0.95 * 10
    ("GAP",     "PL-2", 3.8, "LOW"),     # 0.40 * 0.95 * 10
    ("PARTIAL", "SI-2", 4.7, "MEDIUM"),  # 0.85 * 0.55 * 10
    ("MET",     "AC-7", 0.5, "LOW"),     # 0.90 * 0.05 * 10
])
def test_risk_level_labels(status, control, expected_score, expected_level):
    score, level = score_gap(status, control)
    assert score == pytest.approx(expected_score)
    assert level == expected_level


def test_level_always_matches_first_threshold_cleared():
    for status in ("GAP", "PARTIAL", "MET"):
        for control in ("AC-7", "AU-6", "PE-3", "PL-2"):
            score, level = score_gap(status, control)
            expected = next(label for threshold, label in RISK_LEVELS if score >= threshold)
            assert level == expected


def test_every_family_weight_is_a_sane_fraction():
    assert FAMILY_IMPACT
    for family, weight in FAMILY_IMPACT.items():
        assert len(family) == 2 and family.isalpha()
        assert 0.0 < weight <= 1.0
