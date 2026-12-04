"""Phase 2 - finding schema and scanner mock mode."""

import json
from datetime import datetime, timezone

import pytest
from pydantic import ValidationError

from phase2.finding_schema import Finding, FindingSource, Severity
from phase2.event_log_scanner import (
    EventLogScanner,
    BRUTE_FORCE_THRESHOLD,
    ACCESS_ERRORS,
)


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


# ---------------------------------------------------------------------------
# Privileges - the other reason the Security log cannot be read
# ---------------------------------------------------------------------------
# Having pywin32 installed must not make the tool less usable than not having
# it. Before this fallback existed, a machine with pywin32 present but no
# elevation crashed on OpenEventLog with error 1314 instead of falling back,
# so the whole pipeline was unusable without an admin prompt.


class _FakeWinError(Exception):
    """Stands in for pywintypes.error, which is unavailable off Windows."""

    def __init__(self, winerror, funcname="OpenEventLogW", strerror="denied"):
        super().__init__(winerror, funcname, strerror)
        self.winerror = winerror
        self.funcname = funcname
        self.strerror = strerror


@pytest.fixture
def denied_scanner(monkeypatch):
    """A scanner that believes it is on Windows, with a refusable live read."""
    import types
    import phase2.event_log_scanner as scanner_module

    monkeypatch.setattr(scanner_module, "WINDOWS", True)
    monkeypatch.setattr(
        scanner_module,
        "pywintypes",
        types.SimpleNamespace(error=_FakeWinError),
        raising=False,
    )

    def refuse_with(winerror):
        def _raise(self):
            raise _FakeWinError(winerror)
        monkeypatch.setattr(scanner_module.EventLogScanner, "_scan_live", _raise)
        return scanner_module.EventLogScanner(hours=1)

    return refuse_with


@pytest.mark.parametrize("winerror", sorted(ACCESS_ERRORS))
def test_a_refused_log_read_falls_back_instead_of_crashing(denied_scanner, winerror):
    findings = denied_scanner(winerror).scan()
    assert findings and all(isinstance(f, Finding) for f in findings)


def test_the_fallback_says_elevation_is_what_is_missing(denied_scanner, capsys):
    denied_scanner(1314).scan()
    out = capsys.readouterr().out
    assert "Administrator" in out
    assert "mock mode" in out
    assert "1314" in out, "the Windows error code belongs in the warning"


def test_an_unrelated_windows_error_is_not_swallowed(denied_scanner):
    """Only a refusal means mock mode. A real fault must still surface."""
    with pytest.raises(_FakeWinError):
        denied_scanner(6).scan()        # ERROR_INVALID_HANDLE


def test_a_partial_read_is_not_mixed_into_the_mock_set(monkeypatch):
    """
    If the log is refused partway through, whatever was collected is dropped:
    a few real events blended into the sample set would misrepresent both.
    """
    import types
    import phase2.event_log_scanner as scanner_module

    monkeypatch.setattr(scanner_module, "WINDOWS", True)
    monkeypatch.setattr(
        scanner_module,
        "pywintypes",
        types.SimpleNamespace(error=_FakeWinError),
        raising=False,
    )

    def half_read(self):
        self.findings.append(Finding(
            finding_id="EVT-4625-001",
            source=FindingSource.WINDOWS_EVENT_LOG,
            event_id=4625,
            timestamp=datetime.now(timezone.utc),
            severity=Severity.HIGH,
            description="a real event read before the refusal",
            raw_data={},
        ))
        raise _FakeWinError(1314)

    monkeypatch.setattr(scanner_module.EventLogScanner, "_scan_live", half_read)

    findings = scanner_module.EventLogScanner(hours=1).scan()
    assert not any("read before the refusal" in f.description for f in findings)
