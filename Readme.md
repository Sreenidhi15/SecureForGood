# SecureForGood — AI-Powered Compliance Auditing for Nonprofits

> Automates enterprise-grade security auditing for organizations that cannot afford it. Scans Windows security configurations, maps findings to NIST SP 800-53 controls using GPT-4, identifies compliance gaps, and generates plain-English reports for both technical teams and nonprofit leadership.

[![Python](https://img.shields.io/badge/Python-3.10%2B-blue?logo=python)](https://www.python.org/)
[![NIST SP 800-53](https://img.shields.io/badge/NIST-SP%20800--53%20Rev%205-green)](https://csrc.nist.gov/publications/detail/sp/800-53/rev-5/final)
[![LangChain](https://img.shields.io/badge/LangChain-Agentic-orange)](https://www.langchain.com/)
[![OpenAI](https://img.shields.io/badge/OpenAI-GPT--4-purple)](https://openai.com/)
[![CI](https://github.com/Sreenidhi15/SecureForGood/actions/workflows/ci.yml/badge.svg)](https://github.com/Sreenidhi15/SecureForGood/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

---

## The Problem

Nonprofits, legal aid organizations, community health clinics, and small public-sector agencies handle sensitive data every day — donor records, legal case files, health information, immigration documents. Most of them have no security team, no compliance budget, and no way to know whether their systems meet basic standards.

A professional security audit costs tens of thousands of dollars. This tool makes that audit free and automatic.

---

## What It Does

- Automates enterprise security configuration scanning and maps findings to NIST SP 800-53 compliance controls using GPT-4, reducing manual audit effort by hours
- Identifies compliance gaps and generates risk scores to help under-resourced organizations prioritize security fixes without expensive consultants
- Produces structured PDF and JSON intelligence reports readable by both technical teams and non-technical stakeholders such as nonprofit directors and board members

---

## Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                    Agentic Orchestration Layer                   │
│              (LangChain — Phase 5: Agent Controller)            │
└─────────┬──────────────┬──────────────┬──────────────┬──────────┘
          │              │              │              │
          ▼              ▼              ▼              ▼
   ┌─────────────┐ ┌──────────┐ ┌──────────────┐ ┌──────────────┐
   │  Phase 1    │ │ Phase 2  │ │   Phase 3    │ │   Phase 4    │
   │ NIST Parser │ │ Scanner  │ │ LLM Control  │ │    Gap       │
   │ SQLite FTS5 │ │ Win Logs │ │   Mapper     │ │  Analyzer    │
   │  Database   │ │ AD Config│ │  GPT-4 +     │ │ Risk Scorer  │
   └─────────────┘ └──────────┘ │  Confidence  │ └──────────────┘
                                └──────────────┘
                                        │
                                        ▼
                            ┌───────────────────────┐
                            │        Phase 6         │
                            │   Report Generator     │
                            │  JSON + PDF (ReportLab)│
                            └───────────────────────┘
```

---

## Project Phases

### Phase 1 — NIST Control Database

Downloads and parses the official NIST SP 800-53 Rev 5 OSCAL JSON, stores 1000+ controls in SQLite with FTS5 full-text search, and exposes a ControlDatabase class used by all downstream phases.

```
phase1/
└── nist_parser.py
```

---

### Phase 2 — Windows Security Scanner

Reads Windows Security Event Logs and Active Directory configurations, extracts structured security findings as normalized JSON. Covers failed logons (4625), privilege escalation (4672), policy changes (4719), account lockouts (4740), password policy, and AD group memberships. Runs in mock mode on non-Windows systems for testing.

```
phase2/
├── event_log_scanner.py
├── ad_scanner.py
└── finding_schema.py
```

---

### Phase 3 — LLM Control Mapper

Uses GPT-4 to reason over each finding and identify the most relevant NIST SP 800-53 control IDs. Returns confidence scores (0.0 to 1.0) and natural-language rationale for each mapping. Results are cached in SQLite to avoid redundant API calls.

When no API key is available - in CI, in a demo, or at an organization that
cannot send findings to a third-party service - `--offline` swaps GPT-4 for a
deterministic rule engine that encodes the same NIST knowledge as keyword rules
and returns the identical output shape.

```
phase3/
├── control_mapper.py      # GPT-4 path + SQLite response cache
├── offline_mapper.py      # deterministic rule-based fallback (--offline)
└── prompt_templates.py
```

---

### Phase 4 — Compliance Gap Analyzer

Compares mapped findings against a required-control baseline, flags controls with missing or insufficient evidence, and computes a CVSS-aligned risk score per gap.

Every gap carries the control's official NIST title (from the Phase 1 catalog),
the finding IDs that are evidence for it, a risk score, and one plain-English
remediation sentence. The report also exposes a ranked `priorities` list: the
ten things to fix first, worst risk first.

```
phase4/
├── gap_analyzer.py        # evidence matching, status, priorities
├── risk_scorer.py         # CVSS-aligned score per gap
├── remediation.py         # plain-English "what to do" per control
└── baseline_profiles.py   # low / moderate / high control sets
```

---

### Phase 5 — Agentic Workflow Layer

Builds a LangChain multi-agent pipeline that autonomously orchestrates Phases 2 through 6 end to end without manual intervention. The OrchestratorAgent coordinates scanning, mapping, gap analysis, and report generation as a single autonomous pipeline.

The same six steps also run as a plain deterministic pipeline with `--offline`,
which is what CI executes on every push.

```
phase5/
└── orchestrator.py
```

---

### Phase 6 — Intelligence Report Generator

Uses GPT-4 to write a plain-English executive summary and generates both a structured JSON report for technical teams and a formatted PDF for nonprofit directors and board members. PDF sections include Executive Summary, Compliance Scorecard, and Gap Analysis Detail with color-coded risk levels.

```
phase6/
└── report_generator.py
```

---

## Tech Stack

| Layer | Technology |
|---|---|
| Language | Python 3.10+ |
| Compliance Data | NIST SP 800-53 Rev 5 OSCAL JSON (public domain) |
| Database | SQLite with FTS5 full-text search |
| LLM Reasoning | OpenAI GPT-4 |
| Agentic Framework | LangChain |
| Windows Scanning | pywin32, ldap3 |
| PDF Generation | ReportLab |
| Data Validation | Pydantic |

---

## Getting Started

### Prerequisites

- Python 3.10 or higher
- Windows 10/11 or Windows Server (for Phase 2 live scanning; mock mode available on all platforms)
- An OpenAI API key (for Phases 3 and 6)

### Installation

```bash
git clone https://github.com/Sreenidhi15/SecureForGood.git
cd SecureForGood

python -m venv venv
venv\Scripts\activate

pip install -r requirements.txt
```

For the offline pipeline and the test suite, the smaller set is enough - it
needs no OpenAI, LangChain or Windows packages:

```bash
pip install -r requirements-offline.txt
```

Copy `.env.example` to `.env` and add your OpenAI API key. `.env` is
git-ignored; never commit real keys, and use a read-only service account for
the optional Active Directory settings.

### Run Phase 1

```bash
python phase1/nist_parser.py --refresh
python phase1/nist_parser.py --lookup AC-2
python phase1/nist_parser.py --search "account management"
```

### Run the Full Pipeline

Offline - deterministic, no API key, no network, nothing leaves the machine:

```bash
python phase5/orchestrator.py --offline --baseline moderate --output reports/
```

Agentic - a LangChain agent drives the same six steps and uses GPT-4 for
control mapping and the executive summary:

```bash
python phase5/orchestrator.py --baseline moderate --output reports/
```

Both write `reports/audit_report_<timestamp>.json` and a matching `.pdf`.
On a machine without `pywin32` or a reachable domain controller, Phase 2
falls back to mock findings so the pipeline is still demonstrable.

### Run the Tests

```bash
python -m pytest
```

61 tests covering the finding schema, the scanners' mock mode, the rule-based
mapper, risk scoring, remediation guidance, gap analysis, and one end-to-end
run of the whole pipeline that asserts a real PDF comes out. The suite is
hermetic: no API key, no network, no Windows dependency.

---

## Sample Output

A complete report from a real run is committed under
[`samples/`](samples/) - both the
[PDF](samples/sample_audit_report.pdf) and the
[JSON](samples/sample_audit_report.json), generated with `--offline`
from the scanners' mock findings.

**Finding (Phase 2)**
```json
{
  "finding_id": "EVT-4625-001",
  "event_id": 4625,
  "severity": "HIGH",
  "description": "23 failed logon attempts from 192.168.1.105 within 10 minutes"
}
```

**Control Mapping (Phase 3)**
```json
{
  "control_id": "AC-7",
  "title": "Unsuccessful Logon Attempts",
  "confidence": 0.97,
  "rationale": "Finding directly reflects a violation of AC-7 lockout policy thresholds."
}
```

**Gap Report (Phase 4)**
```json
{
  "control_id": "AC-7",
  "title": "Unsuccessful Logon Attempts",
  "status": "MET",
  "confidence": 0.9,
  "risk_score": 0.5,
  "risk_level": "LOW",
  "evidence": ["EVT-4625-001", "EVT-4740-001", "BF-001"],
  "recommendation": "In place - keep it that way: lock an account automatically after five failed sign-in attempts."
}
```

**Run Summary (Phase 5, offline)**
```
[5/6  Gap analysis     ] MET: 7 | PARTIAL: 1 | GAP: 150 | Compliance: 4.4%
[6/6  Report generation] reports/audit_report_20261201_034435.pdf
```

---

## Repository Layout

```
SecureForGood/
├── phase1/            NIST SP 800-53 catalog -> SQLite + FTS5
├── phase2/            Windows Event Log and Active Directory scanners
├── phase3/            GPT-4 control mapper + offline rule engine
├── phase4/            Gap analysis, risk scoring, remediation guidance
├── phase5/            Pipeline orchestrator (agentic and offline modes)
├── phase6/            JSON + PDF intelligence reports
├── samples/           A committed example report (PDF + JSON)
├── tests/             Pytest suite, including an end-to-end pipeline test
├── .github/workflows/ CI: tests on 3.10-3.12 + offline pipeline smoke test
├── data/              Generated databases and findings (git-ignored)
└── reports/           Generated audit reports (git-ignored)
```

---

## Security Notes

- `.env` is git-ignored and `.env.example` ships only placeholders. No key,
  password or domain name belongs in the repository.
- The Active Directory scanner only needs read access. Point it at a
  read-only service account, never a Domain Admin.
- Findings and reports contain real account names and host names from the
  scanned environment. `data/` and `reports/` are git-ignored for that reason;
  treat their contents as sensitive.
- `--offline` performs the entire audit locally: no finding is ever sent to a
  third-party API.

---

## Roadmap

- [x] Phase 1: NIST SP 800-53 control database with SQLite/FTS5
- [x] Phase 2: Windows Event Log and AD scanner
- [x] Phase 3: GPT-4 control mapping with confidence scoring
- [x] Phase 4: Gap analysis and CVSS-aligned risk scoring
- [x] Phase 5: LangChain agentic orchestration layer
- [x] Phase 6: JSON and PDF intelligence report generation
- [x] Test suite and GitHub Actions CI (tests on Python 3.10-3.12 plus an offline pipeline smoke test)
- [x] Offline mode: full audit with no API key and no outbound network calls
- [ ] Stretch: ISO 27001 and SOC 2 dual-mapping support

---

## License

MIT License. See [LICENSE](LICENSE) for details.

NIST SP 800-53 data is from the [NIST OSCAL Content Repository](https://github.com/usnistgov/oscal-content) and is in the public domain.
