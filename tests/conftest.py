"""Shared pytest fixtures and path setup for the SecureForGood test suite."""

import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


@pytest.fixture
def sample_findings():
    """Four findings covering the detectors Phase 2 ships with."""
    return [
        {
            "finding_id": "EVT-4625-001",
            "source": "Windows Security Event Log",
            "event_id": 4625,
            "severity": "HIGH",
            "description": "Failed logon attempt by account 'svc_backup' from 192.0.2.10",
        },
        {
            "finding_id": "BF-001",
            "source": "Windows Security Event Log",
            "event_id": None,
            "severity": "CRITICAL",
            "description": "Possible brute-force attack: account 'svc_backup' had 23 failed logons in the last 24 hours",
        },
        {
            "finding_id": "AD-PWD-001",
            "source": "Password Policy",
            "event_id": None,
            "severity": "HIGH",
            "description": "Password minimum length is 8 characters, below the recommended 12",
        },
        {
            "finding_id": "AD-GRP-001",
            "source": "Active Directory",
            "event_id": None,
            "severity": "MEDIUM",
            "description": "Privileged group 'Domain Admins' has 7 members, which exceeds least privilege expectations",
        },
    ]
