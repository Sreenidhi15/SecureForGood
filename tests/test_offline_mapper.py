"""Phase 3 - deterministic rule-based control mapper."""

from phase3.offline_mapper import (
    map_finding_offline,
    MAX_CONTROLS_PER_FINDING,
    MIN_CONFIDENCE,
)


def test_output_shape_matches_llm_contract(sample_findings):
    result = map_finding_offline(sample_findings[0])
    assert set(result) >= {"finding_id", "mapped_controls"}
    assert result["finding_id"] == "EVT-4625-001"
    for mapping in result["mapped_controls"]:
        assert set(mapping) == {"control_id", "title", "confidence", "rationale"}
        assert isinstance(mapping["rationale"], str) and mapping["rationale"]


def test_failed_logon_maps_to_ac_7(sample_findings):
    controls = [m["control_id"] for m in map_finding_offline(sample_findings[0])["mapped_controls"]]
    assert "AC-7" in controls


def test_password_policy_maps_to_ia_5(sample_findings):
    controls = [m["control_id"] for m in map_finding_offline(sample_findings[2])["mapped_controls"]]
    assert "IA-5" in controls


def test_privileged_group_maps_to_least_privilege(sample_findings):
    controls = [m["control_id"] for m in map_finding_offline(sample_findings[3])["mapped_controls"]]
    assert "AC-6" in controls


def test_account_name_does_not_trigger_an_unrelated_control(sample_findings):
    """An account called 'svc_backup' is not a backup control finding (CP-9)."""
    controls = [m["control_id"] for m in map_finding_offline(sample_findings[0])["mapped_controls"]]
    assert "CP-9" not in controls


def test_stale_account_finding_maps_to_account_management():
    result = map_finding_offline({
        "finding_id": "ADS-001",
        "severity": "MEDIUM",
        "description": "14 enabled user accounts have not logged in for more than 90 days",
    })
    assert "AC-2" in [m["control_id"] for m in result["mapped_controls"]]


def test_results_are_sorted_by_confidence_descending(sample_findings):
    for finding in sample_findings:
        scores = [m["confidence"] for m in map_finding_offline(finding)["mapped_controls"]]
        assert scores == sorted(scores, reverse=True)


def test_respects_limits(sample_findings):
    for finding in sample_findings:
        mapped = map_finding_offline(finding)["mapped_controls"]
        assert 1 <= len(mapped) <= MAX_CONTROLS_PER_FINDING
        assert all(m["confidence"] >= MIN_CONFIDENCE for m in mapped)
        assert all(0.0 <= m["confidence"] <= 1.0 for m in mapped)


def test_unmatched_finding_still_returns_an_auditable_control():
    result = map_finding_offline({
        "finding_id": "X-1",
        "severity": "LOW",
        "description": "The office kettle was moved to a different shelf.",
    })
    assert [m["control_id"] for m in result["mapped_controls"]] == ["AU-2"]


def test_mapping_is_deterministic(sample_findings):
    first = map_finding_offline(sample_findings[1])
    second = map_finding_offline(sample_findings[1])
    assert first == second


def test_severity_raises_confidence_for_critical_findings():
    base = {"finding_id": "A", "description": "Failed logon attempt for user", "severity": "MEDIUM"}
    critical = dict(base, severity="CRITICAL")
    low = dict(base, severity="LOW")

    def conf(finding):
        return map_finding_offline(finding)["mapped_controls"][0]["confidence"]

    assert conf(critical) > conf(base) > conf(low)


def test_no_duplicate_controls_in_one_mapping():
    result = map_finding_offline({
        "finding_id": "DUP-1",
        "severity": "HIGH",
        "description": "Repeated failed logon attempts caused the account to be locked out",
    })
    ids = [m["control_id"] for m in result["mapped_controls"]]
    assert len(ids) == len(set(ids))
