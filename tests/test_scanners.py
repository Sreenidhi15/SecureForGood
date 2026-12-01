"""Phase 2 - finding schema and scanner mock mode."""

import json
from datetime import datetime, timezone

import pytest
from pydantic import ValidationError

from phase2.finding_schema import Finding, FindingSource, Severity
from phase2.event_log_scanner import EventLogScanner, BRUTE_FORCE_THRESHOLD


def test_finding_requires_its_core_fields():
    with pytest.raises(ValidationError):
        Finding(finding_id="X-1")


def test_finding_round_trips_through_json():
    finding = Finding(
        finding_id="EVT-4625-001",
        source=FindingSource.WINDOWS_EVENT_LOG,
        event_id=4625,
        timestamp=datetime.now(timezone.utc),
        severity=Severity.HIGH,
        description="Failed logon attempt",
        raw_data={"field_5": "svc_backup"},
    )
    payload = json.loads(json.dumps(finding.model_dump(mode="json"), default=str))
    assert payload["finding_id"] == "EVT-4625-001"
    assert payload["severity"] == "HIGH"
    assert payload["source"] == FindingSource.WINDOWS_EVENT_LOG.value


def test_severity_must_be_a_known_level():
    with pytest.raises(ValidationError):
        Finding(
            finding_id="X-1",
            source=FindingSource.ACTIVE_DIRECTORY,
            timestamp=datetime.now(timezone.utc),
            severity="SPICY",
            description="nope",
        )


def test_mock_scan_returns_usable_findings():
    findings = EventLogScanner(hours=24)._mock_findings()
    assert findings
    for finding in findings:
        assert finding.finding_id
        assert finding.description
        assert finding.severity in {s.value for s in Severity}


def test_mock_scan_includes_a_brute_force_finding():
    descriptions = [f.description for f in EventLogScanner(hours=24)._mock_findings()]
    assert any("brute-force" in d for d in descriptions)


def test_brute_force_threshold_is_conservative():
    assert 3 <= BRUTE_FORCE_THRESHOLD <= 10


def test_scan_falls_back_to_mock_mode_off_windows(monkeypatch):
    import phase2.event_log_scanner as scanner_module

    monkeypatch.setattr(scanner_module, "WINDOWS", False)
    findings = scanner_module.EventLogScanner(hours=1).scan()
    assert findings and all(isinstance(f, Finding) for f in findings)
