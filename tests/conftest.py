"""
Shared fixtures for the SecureForGood test suite.

The pipeline calls a language model in Phases 3 and 6. The suite must stay
hermetic - no API key, no network, no cost, no flaky model output - so every
test injects StubLLM in place of a real provider client. It implements the
same two-method surface the real LLMClient exposes (complete / describe),
which is the whole point of keeping that surface small.
"""

import json
import re
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


# ---------------------------------------------------------------------------
# A stand-in for the model
# ---------------------------------------------------------------------------

# Canned mappings, chosen by keyword so the stub's answers are at least
# plausible for the finding it is given. This is test scaffolding, not a
# shipped fallback - the real pipeline has no rule-based path.
_CANNED: list[tuple[str, list[tuple[str, float, str]]]] = [
    (r"failed logon|brute[- ]force|locked out",
     [("AC-7", 0.93, "Repeated failed authentication is what AC-7 limits."),
      ("AU-6", 0.78, "Detecting it depends on reviewing audit records."),
      ("SI-4", 0.72, "Attack indicators fall under system monitoring.")]),
    (r"privilege|elevated",
     [("AC-6", 0.90, "Elevated privilege must be minimized under AC-6."),
      ("AU-2", 0.74, "Privilege assignment is an auditable event.")]),
    (r"password",
     [("IA-5", 0.91, "Password strength requirements are governed by IA-5."),
      ("AC-2", 0.70, "Credential settings are part of account management.")]),
    (r"domain admins|privileged group",
     [("AC-6", 0.89, "Oversized admin groups violate least privilege."),
      ("AC-2", 0.76, "Group membership must be reviewed under AC-2.")]),
    (r"not logged in|stale|inactive",
     [("AC-2", 0.88, "Unused accounts must be disabled under AC-2."),
      ("PS-4", 0.64, "Lingering accounts suggest incomplete termination.")]),
    (r"audit policy|logging disabled",
     [("AU-9", 0.90, "Altering audit configuration is what AU-9 prevents."),
      ("CM-5", 0.71, "Only authorized staff may change security settings.")]),
]

_FALLBACK = [("AU-2", 0.55, "Retained as an auditable event pending analyst review.")]

_SUMMARY = (
    "This audit checked your systems against a standard set of security practices. "
    "Most of them are not yet in place, which is normal for an organization without "
    "a security team.\n\n"
    "A gap does not mean something has gone wrong today. It means that if something "
    "did go wrong, there is no safeguard in place to catch it or limit the damage.\n\n"
    "Start with the first item in the priority table. None of them require buying new "
    "software; most are settings changes or a short written procedure."
)


class StubLLM:
    """
    Minimal stand-in for LLMClient. Records every call so tests can assert on
    what the pipeline actually asked for.
    """

    model = "stub-model-1"

    def __init__(self, response: str | None = None, fail_with: Exception | None = None):
        self.calls: list[dict] = []
        self._response = response
        self._fail_with = fail_with

    def describe(self) -> str:
        return f"stub/{self.model}"

    def complete(self, system: str, user: str, max_tokens: int = 1024) -> str:
        self.calls.append({"system": system, "user": user, "max_tokens": max_tokens})

        if self._fail_with is not None:
            raise self._fail_with
        if self._response is not None:
            return self._response

        # A mapping prompt asks for a JSON object with mapped_controls.
        if "mapped_controls" in user:
            return json.dumps(self._mapping_for(user))
        # The report asks for one "why this matters" line per priority.
        if "why_it_matters" in user:
            return json.dumps(self._explanations_for(user))
        return _SUMMARY

    # ------------------------------------------------------------------

    @staticmethod
    def _mapping_for(prompt: str) -> dict:
        match = re.search(r"Finding ID:\s*(\S+)", prompt)
        finding_id = match.group(1) if match else "UNKNOWN"

        chosen = _FALLBACK
        for pattern, mappings in _CANNED:
            if re.search(pattern, prompt, re.IGNORECASE):
                chosen = mappings
                break

        return {
            "finding_id": finding_id,
            "mapped_controls": [
                {"control_id": cid, "confidence": conf, "rationale": why}
                for cid, conf, why in chosen
            ],
        }


    @staticmethod
    def _explanations_for(prompt: str) -> dict:
        ids = re.findall(r'- id "([^"]+)"', prompt)
        return {
            "why_it_matters": {
                cid: f"Without this, an intruder has an unguarded route in ({cid})."
                for cid in ids
            }
        }


@pytest.fixture
def stub_llm():
    return StubLLM()


# ---------------------------------------------------------------------------
# Sample data
# ---------------------------------------------------------------------------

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


@pytest.fixture
def mapped(sample_findings, stub_llm, tmp_path):
    """Findings put through the real ControlMapper against the stub model."""
    from phase3.control_mapper import ControlMapper, MappingCache

    cache = MappingCache(db_path=str(tmp_path / "cache.db"))
    return ControlMapper(client=stub_llm, cache=cache).map_all(sample_findings)
