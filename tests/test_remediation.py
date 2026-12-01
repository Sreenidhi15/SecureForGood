"""Phase 4 - plain-English remediation guidance."""

import pytest

from phase4.baseline_profiles import BASELINES
from phase4.remediation import (
    recommend,
    CONTROL_GUIDANCE,
    FAMILY_GUIDANCE,
    GENERIC_GUIDANCE,
)


def test_known_control_returns_its_specific_guidance():
    assert recommend("AC-7") == CONTROL_GUIDANCE["AC-7"]


def test_control_id_is_case_insensitive():
    assert recommend("ac-7") == recommend("AC-7")


def test_unknown_control_falls_back_to_family_guidance():
    assert recommend("AC-9999") == FAMILY_GUIDANCE["AC"]


def test_unknown_family_falls_back_to_generic_guidance():
    assert recommend("ZZ-1") == GENERIC_GUIDANCE


def test_partial_and_met_statuses_are_framed_differently():
    gap = recommend("AC-7", "GAP")
    partial = recommend("AC-7", "PARTIAL")
    met = recommend("AC-7", "MET")
    assert gap != partial != met
    assert partial.startswith("Partially in place")
    assert met.startswith("In place")


@pytest.mark.parametrize("baseline", sorted(BASELINES))
def test_every_baseline_control_gets_actionable_text(baseline):
    for control_id in BASELINES[baseline]:
        text = recommend(control_id)
        assert text and text[0].isupper() and text.endswith(".")


def test_guidance_avoids_jargon_the_audience_will_not_know():
    jargon = ("OSCAL", "SIEM", "GPO", "LDAP bind", "CVSS")
    for text in CONTROL_GUIDANCE.values():
        assert not any(term in text for term in jargon)
