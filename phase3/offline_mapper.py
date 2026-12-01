"""
offline_mapper.py
=================
Deterministic, rule-based fallback for the GPT-4 control mapper.

Why this exists
---------------
Phase 3 normally asks GPT-4 to reason over each finding. That needs an
OpenAI API key and costs money. For three situations we need a mapper that
works with neither:

  1. CI / unit tests, which must be hermetic and offline.
  2. Reproducible demos, where the same input must give the same output.
  3. Organizations that cannot send security findings to a third-party API.

The rules below encode the same NIST SP 800-53 Rev 5 knowledge the prompt
asks GPT-4 for, just expressed as keyword patterns instead of a model call.
Confidence values are intentionally conservative: a keyword match is weaker
evidence than a model's judgement, so nothing here is scored above 0.95.

Used by control_mapper.ControlMapper when it is constructed with
offline=True (or via `python phase3/control_mapper.py --offline`).
"""

from __future__ import annotations

import re

# ---------------------------------------------------------------------------
# Rule table
# ---------------------------------------------------------------------------
# Each rule: (pattern, [(control_id, title, confidence, rationale)])
# Patterns are matched case-insensitively against the finding description.

_RULES: list[tuple[str, list[tuple[str, str, float, str]]]] = [
    (
        r"brute[- ]?force|repeated failed|failed logon|unsuccessful logon|lock(ed)? ?out",
        [
            ("AC-7", "Unsuccessful Logon Attempts", 0.88,
             "Repeated failed authentication attempts are exactly the condition AC-7 "
             "requires the system to limit and respond to."),
            ("AU-6", "Audit Record Review, Analysis, and Reporting", 0.74,
             "Detecting this pattern depends on reviewing and correlating audit records "
             "as required by AU-6."),
            ("SI-4", "System Monitoring", 0.70,
             "Indicators of attack against accounts fall under the system monitoring "
             "objectives of SI-4."),
        ],
    ),
    (
        r"special privilege|privilege escalation|elevated|admin rights",
        [
            ("AC-6", "Least Privilege", 0.86,
             "Assignment of elevated privileges must be justified and minimized under AC-6."),
            ("AU-2", "Event Logging", 0.71,
             "Privilege assignment is an auditable event that AU-2 requires to be logged."),
        ],
    ),
    (
        r"audit policy (was )?changed|logging disabled|audit log cleared",
        [
            ("AU-9", "Protection of Audit Information", 0.87,
             "Changing or clearing audit configuration is the tampering scenario AU-9 protects against."),
            ("CM-5", "Access Restrictions for Change", 0.72,
             "Only authorized personnel may alter security-relevant configuration under CM-5."),
        ],
    ),
    (
        r"\bpassword\s+(policy|minimum|length|age|complexity|reuse|history|never expires)"
        r"|minimum\s+password|password\s+policy|passphrase",
        [
            ("IA-5", "Authenticator Management", 0.89,
             "Password strength, lifetime and reuse requirements are governed by IA-5."),
            ("AC-2", "Account Management", 0.68,
             "Credential settings are part of the account lifecycle managed under AC-2."),
        ],
    ),
    (
        r"stale account|inactive account|dormant|not logged in for|disabled account",
        [
            ("AC-2", "Account Management", 0.85,
             "AC-2 requires disabling and reviewing accounts that are no longer in use."),
            ("PS-4", "Personnel Termination", 0.61,
             "Lingering accounts frequently indicate an incomplete termination process."),
        ],
    ),
    (
        r"domain admins|enterprise admins|schema admins|privileged group|administrators group",
        [
            ("AC-6", "Least Privilege", 0.87,
             "Oversized privileged group membership is a direct least-privilege violation."),
            ("AC-2", "Account Management", 0.74,
             "Privileged group membership must be reviewed as part of account management."),
        ],
    ),
    (
        r"guest account|anonymous|null session|everyone group",
        [
            ("AC-3", "Access Enforcement", 0.80,
             "Unauthenticated or shared access paths bypass the access enforcement AC-3 requires."),
            ("IA-2", "Identification and Authentication (Organizational Users)", 0.76,
             "Access without an individual identity defeats IA-2 user authentication."),
        ],
    ),
    (
        r"kerberos|delegation|\bspn\b|service principal|service account",
        [
            ("IA-2", "Identification and Authentication (Organizational Users)", 0.72,
             "Service-identity weaknesses undermine the authentication guarantees of IA-2."),
            ("AC-6", "Least Privilege", 0.66,
             "Service accounts commonly hold more privilege than their function requires."),
        ],
    ),
    (
        r"encrypt|\btls\b|\bssl\b|cleartext|plain ?text|unencrypted|\bldap\b(?!s)",
        [
            ("SC-8", "Transmission Confidentiality and Integrity", 0.83,
             "Data carried without encryption is the exposure SC-8 is written to prevent."),
            ("SC-13", "Cryptographic Protection", 0.70,
             "Use of approved cryptography for protected data is required by SC-13."),
        ],
    ),
    (
        r"\bpatch|\bupdates?\b|outdated|unsupported|end[- ]of[- ]life|vulnerab",
        [
            ("SI-2", "Flaw Remediation", 0.84,
             "Missing or late patching is the flaw-remediation failure addressed by SI-2."),
            ("RA-5", "Vulnerability Monitoring and Scanning", 0.69,
             "Identifying such conditions requires the scanning regime of RA-5."),
        ],
    ),
    (
        r"antivirus|malware|defender|endpoint protection",
        [
            ("SI-3", "Malicious Code Protection", 0.86,
             "Endpoint malware protection status is governed directly by SI-3."),
        ],
    ),
    (
        r"firewall|open port|inbound rule|exposed service",
        [
            ("SC-7", "Boundary Protection", 0.82,
             "Network exposure and boundary filtering are the subject of SC-7."),
            ("CM-7", "Least Functionality", 0.67,
             "Unnecessary exposed services conflict with the least-functionality requirement of CM-7."),
        ],
    ),
    (
        # \b on each side so an account named "svc_backup" is not read as a backup finding
        r"\bbackups?\b|\brestore[ds]?\b|\brecovery\b",
        [
            ("CP-9", "System Backup", 0.80,
             "Backup coverage and integrity are required by CP-9."),
        ],
    ),
    (
        r"\bmfa\b|multi[- ]?factor|two[- ]?factor|smart ?card",
        [
            ("IA-2", "Identification and Authentication (Organizational Users)", 0.88,
             "Multifactor authentication for user access is mandated by IA-2 enhancements."),
        ],
    ),
    (
        r"remote desktop|\brdp\b|\bvpn\b|remote access",
        [
            ("AC-17", "Remote Access", 0.84,
             "Remote access paths must be authorized, monitored and protected under AC-17."),
        ],
    ),
]

_COMPILED = [(re.compile(pattern, re.IGNORECASE), mappings) for pattern, mappings in _RULES]

# Fallback when nothing matches: log the event, but say so honestly.
_FALLBACK = [
    ("AU-2", "Event Logging", 0.55,
     "No specific control keyword matched; the finding is retained as an auditable "
     "event under AU-2 and should be reviewed by an analyst."),
]

MAX_CONTROLS_PER_FINDING = 3
MIN_CONFIDENCE = 0.5

# Severity nudges confidence slightly, mirroring how the LLM prompt weighs it.
_SEVERITY_BONUS = {
    "CRITICAL": 0.04,
    "HIGH": 0.02,
    "MEDIUM": 0.0,
    "LOW": -0.03,
    "INFO": -0.05,
}


def map_finding_offline(finding: dict) -> dict:
    """
    Map one finding to NIST SP 800-53 controls using keyword rules.

    Returns the same shape the GPT-4 path returns, so downstream phases
    cannot tell the difference:

        {"finding_id": ..., "mapped_controls": [
            {"control_id", "title", "confidence", "rationale"}, ...
        ], "mapper": "offline-rules"}
    """
    description = str(finding.get("description", ""))
    severity = str(finding.get("severity", "MEDIUM")).upper()
    bonus = _SEVERITY_BONUS.get(severity, 0.0)

    best: dict[str, tuple[str, float, str]] = {}
    for pattern, mappings in _COMPILED:
        if not pattern.search(description):
            continue
        for control_id, title, confidence, rationale in mappings:
            score = round(min(0.95, max(0.0, confidence + bonus)), 2)
            current = best.get(control_id)
            if current is None or score > current[1]:
                best[control_id] = (title, score, rationale)

    if not best:
        for control_id, title, confidence, rationale in _FALLBACK:
            best[control_id] = (title, confidence, rationale)

    mapped = [
        {
            "control_id": control_id,
            "title": title,
            "confidence": score,
            "rationale": rationale,
        }
        for control_id, (title, score, rationale) in best.items()
        if score >= MIN_CONFIDENCE
    ]
    mapped.sort(key=lambda m: (-m["confidence"], m["control_id"]))

    return {
        "finding_id": finding.get("finding_id", "UNKNOWN"),
        "mapped_controls": mapped[:MAX_CONTROLS_PER_FINDING],
        "mapper": "offline-rules",
    }
