# SecureForGood - AI-Powered Compliance Auditing for Nonprofits

> Automates enterprise-grade security auditing for organizations that cannot afford it. Scans Windows security configurations, has a language model map findings to NIST SP 800-53 controls, identifies compliance gaps, and generates plain-English reports for both technical teams and nonprofit leadership.

[![Python](https://img.shields.io/badge/Python-3.10%2B-blue?logo=python)](https://www.python.org/)
[![NIST SP 800-53](https://img.shields.io/badge/NIST-SP%20800--53%20Rev%205-green)](https://csrc.nist.gov/publications/detail/sp/800-53/rev-5/final)
[![LangChain](https://img.shields.io/badge/LangChain-Agentic-orange)](https://www.langchain.com/)
[![CI](https://github.com/Sreenidhi15/SecureForGood/actions/workflows/ci.yml/badge.svg)](https://github.com/Sreenidhi15/SecureForGood/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

---

## The Problem

Nonprofits, legal aid organizations, community health clinics, and small public-sector agencies handle sensitive data every day - donor records, legal case files, health information, immigration documents. Most of them have no security team, no compliance budget, and no way to know whether their systems meet basic standards.

A professional security audit costs tens of thousands of dollars. This tool makes that audit free and automatic.

---

## What It Does

- Automates enterprise security configuration scanning and has a language model map findings to NIST SP 800-53 compliance controls, reducing manual audit effort by hours
- Identifies compliance gaps and generates risk scores to help under-resourced organizations prioritize security fixes without expensive consultants
- Produces **two reports from every run**: a structured JSON report for technical teams and a formatted PDF for non-technical stakeholders such as nonprofit directors and board members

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
   │  Database   │ │ AD Config│ │ + Confidence │ │ Risk Scorer  │
   └─────────────┘ └──────────┘ └──────────────┘ └──────────────┘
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

### Phase 1 - NIST Control Database

Downloads and parses the official NIST SP 800-53 Rev 5 OSCAL JSON, stores 1000+ controls in SQLite with FTS5 full-text search, and exposes a ControlDatabase class used by all downstream phases.

```
phase1/
  nist_parser.py
```

---

### Phase 2 - Windows Security Scanner

Reads Windows Security Event Logs and Active Directory configurations, extracts structured security findings as normalized JSON. Covers failed logons (4625), privilege escalation (4672), policy changes (4719), account lockouts (4740), password policy, and AD group memberships. Runs in mock mode on non-Windows systems for testing.

Without a Windows domain to scan, `finding_generator.py` invents a plausible
one instead, so the pipeline can be exercised by anyone. Five profiles describe
different kinds of organization, and a seed makes any of them reproducible:

```bash
python phase2/finding_generator.py --list-profiles
python phase2/finding_generator.py --profile breached --seed 7
```

| Profile | What it simulates |
|---|---|
| `small-office` | A ten-person nonprofit office. Ordinary neglect, no attack. |
| `clinic` | A community health clinic: shared kiosks, high staff turnover. |
| `legal-aid` | A legal aid office holding case files. Tight on staff and budget. |
| `breached` | An attack in progress. Noisy and urgent. |
| `well-run` | A well-managed office - few findings, mostly minor. |

Every address it emits is from an RFC 5737 documentation range
(192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24), which cannot be routed and can
never belong to a real organization. Generated findings are therefore safe to
commit, paste into an issue, or send to a model. Account and host names are
fictional for the same reason.

```
phase2/
  event_log_scanner.py
  ad_scanner.py
  finding_generator.py   # synthetic findings, for testing without Windows
  finding_schema.py
```

---

### Phase 3 - LLM Control Mapper

A language model reasons over each finding and identifies the most relevant NIST
SP 800-53 control IDs, returning a confidence score (0.0 to 1.0) and a
natural-language rationale for each mapping. **This is the only mapping path -
there is no rule-based fallback**, because keyword rules cannot read a finding
they were not written for, and a compliance mapping that silently degrades is
worse than one that fails loudly.

What the mapper guarantees on top of whatever the model returns:

- The `finding_id` always comes from the scanner, never from the model's reply
- Control IDs are upper-cased, de-duplicated, and capped at 3 per finding
- Mappings below 0.5 confidence are dropped, and confidence is clamped to 1.0
- A reply that cannot be parsed records an error on that finding and the audit
  continues; failures are never cached, so they are retried
- Successful mappings are cached in SQLite, keyed by model **and** finding text

```
phase3/
  llm_client.py          # one provider-agnostic complete() surface
  control_mapper.py      # prompt, normalization, SQLite response cache
  prompt_templates.py
```

---

### Phase 4 - Compliance Gap Analyzer

Compares mapped findings against a required-control baseline, flags controls with missing or insufficient evidence, and computes a CVSS-aligned risk score per gap.

Every gap carries the control's official NIST title (from the Phase 1 catalog),
the finding IDs that are evidence for it, a risk score, and one plain-English
remediation sentence. The report also exposes a ranked `priorities` list: the
ten things to fix first, worst risk first.

```
phase4/
  gap_analyzer.py        # evidence matching, status, priorities
  risk_scorer.py         # CVSS-aligned score per gap
  remediation.py         # plain-English "what to do" per control
  baseline_profiles.py   # low / moderate / high control sets
```

---

### Phase 5 - Agentic Workflow Layer

Orchestrates Phases 2 through 6 end to end without manual intervention. The
default run executes the six steps in order; `--agentic` hands the same six
steps to a LangChain agent that decides the order itself.

```
phase5/
  orchestrator.py
```

---

### Phase 6 - Intelligence Report Generator

The model writes a plain-English executive summary aimed at readers with no
technical background, plus one "why this matters" sentence per priority action -
a concrete consequence rather than a restatement of the requirement. Both come
from two model calls for the whole report, not one per item.

The generator renders **both formats from the same gap report**: structured JSON
for technical teams, and a PDF built to be read in layers by someone who has
never seen a compliance report before.

| Page | What it does |
|---|---|
| Cover | One number - the compliance score - as a dial, with what it is a number of, and a plain statement that a low score is the normal starting point. |
| Executive summary | The model's three paragraphs, plus a "how to read this report" box explaining what the statuses and the risk score actually mean. |
| Where the weaknesses are | A bar chart of the areas with the most unmet requirements. |
| What to fix first | Ten cards: rank, risk colour, the control in plain language, why it matters, what to do. |
| Compliance by area | All 20 NIST control families, weakest first, with a one-line description of each. |
| Full detail | Every unmet control, for the technical reader. |
| Glossary | Control, baseline, status, confidence, risk score - defined in plain terms. |

An empty summary is an error, not a blank page. A failure to produce the "why
this matters" lines is not: the report drops them and keeps the audit, which
cost real API calls to produce.

```
phase6/
  report_generator.py
```

---

## Choosing a Model Provider

Phases 3 and 6 go through one adapter, `phase3/llm_client.py`, so the provider
is a setting rather than a rewrite. Set `LLM_PROVIDER` in `.env`:

| `LLM_PROVIDER` | Default model | Key from | Notes |
|---|---|---|---|
| `anthropic` (default) | `claude-opus-5-5` | [platform.claude.com](https://platform.claude.com) | Paid. API billing is separate from a Claude.ai subscription - a Pro/Team/Education seat does **not** include it. |
| `groq` | `llama-3.3-70b-versatile` | [console.groq.com/keys](https://console.groq.com/keys) | Free tier, no card required. The recommended way to develop against this project. |
| `gemini` | `gemini-flash-lite-latest` | [aistudio.google.com/apikey](https://aistudio.google.com/apikey) | Free tier, any Google account. The *lite* model on purpose - on the free tier the full Flash models answer `503` immediately, having no free capacity. |
| `openrouter` | `meta-llama/llama-3.3-70b-instruct` | [openrouter.ai/keys](https://openrouter.ai/keys) | Many models behind one key. |
| `openai` | `gpt-4o-mini` | [platform.openai.com](https://platform.openai.com/api-keys) | Paid. |
| `ollama` | `llama3.1` | (none) | Runs locally. No key, no network, nothing leaves the machine. |

`LLM_MODEL` overrides the default model for whichever provider is selected, and
`--provider` / `--model` override both on the command line.

> **Before you point this at a real network:** free tiers generally reserve the
> right to train on what you send them, and a finding contains live account
> names, host names and IP addresses. Develop against a free provider with the
> mock findings; use a paid endpoint - or `ollama`, which sends nothing
> anywhere - for a real environment.

A full audit of the mock findings is about nine model calls, so it costs
roughly a cent on a paid provider and nothing on a free one.

Free endpoints rate-limit and shed load constantly, and nine sequential calls
give them nine chances to do it, so the adapter retries `408/429/500/502/503/504`
and timeouts with exponential backoff (2s, 4s, 8s) rather than losing the run to
one transient refusal. A `400` is never retried - it will fail identically every
time - and `401`/`403`/`404` are translated into a message naming the variable
or the model to change, instead of a bare status code.

---

## Tech Stack

| Layer | Technology |
|---|---|
| Language | Python 3.10+ |
| Compliance Data | NIST SP 800-53 Rev 5 OSCAL JSON (public domain) |
| Database | SQLite with FTS5 full-text search |
| LLM Reasoning | Claude by default; Groq, Gemini, OpenRouter, OpenAI or local Ollama via one adapter |
| Agentic Framework | LangChain |
| Windows Scanning | pywin32, ldap3 |
| PDF Generation | ReportLab |
| Data Validation | Pydantic |

---

## Getting Started

### Prerequisites

- Python 3.10 or higher
- Windows 10/11 or Windows Server (for Phase 2 live scanning; mock mode available on all platforms)
- An API key for one of the providers above (for Phases 3 and 6)

### Installation

```bash
git clone https://github.com/Sreenidhi15/SecureForGood.git
cd SecureForGood

python -m venv venv
venv\Scripts\activate

pip install -r requirements.txt
```

To run only the test suite, the smaller set is enough - it needs no provider
SDK, no LangChain and no Windows packages:

```bash
pip install -r requirements-dev.txt
```

Copy `.env.example` to `.env` and add a key for your chosen provider. `.env` is
git-ignored; never commit real keys, and use a read-only service account for
the optional Active Directory settings.

### Run Phase 1

```bash
python phase1/nist_parser.py --refresh
python phase1/nist_parser.py --lookup AC-2
python phase1/nist_parser.py --search "account management"
```

### Run the Full Pipeline

```bash
python phase5/orchestrator.py --baseline moderate --output reports/
```

Override the provider for a single run without touching `.env`:

```bash
python phase5/orchestrator.py --provider groq --baseline moderate --output reports/
```

Audit a synthetic organization instead of scanning, which is how to try the
project on any machine. This collapses the two scans and the merge into one
generate step, so the run is four steps rather than six:

```bash
python phase5/orchestrator.py --profile breached --seed 7 --baseline moderate --output reports/
```

Hand the same six steps to a LangChain agent instead of running them in order:

```bash
python phase5/orchestrator.py --agentic --baseline moderate --output reports/
```

Every run writes **both** `reports/audit_report_<timestamp>.json` and the
matching `.pdf`. On a machine without `pywin32` or a reachable domain
controller, Phase 2 falls back to mock findings so the pipeline is still
demonstrable.

### Run the Tests

```bash
python -m pytest
```

129 tests covering the provider adapter, the finding schema, the scanners' mock
mode, the synthetic finding generator, the control mapper's normalization and cache, risk scoring, remediation
guidance, gap analysis, and one end-to-end run of the whole pipeline that
asserts both report formats come out and that the PDF is a real PDF. The suite
is hermetic: it injects a stub in place of the model, so it needs no API key,
no network and no Windows dependency, and it costs nothing to run.

---

## Sample Output

A complete report from a real run is committed under
[`samples/`](samples/) - both the
[PDF](samples/sample_audit_report.pdf) and the
[JSON](samples/sample_audit_report.json), generated from the scanners' mock
findings.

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

**Run Summary (Phase 5)**
```
[5/6  Gap analysis     ] MET: 7 | PARTIAL: 1 | GAP: 150 | Compliance: 4.4%
[6/6  Report generation] reports/audit_report_20261201_034435.pdf
```

---

## Repository Layout

```
SecureForGood/
  phase1/            NIST SP 800-53 catalog -> SQLite + FTS5
  phase2/            Windows Event Log and AD scanners + synthetic finding generator
  phase3/            Provider adapter + LLM control mapper
  phase4/            Gap analysis, risk scoring, remediation guidance
  phase5/            Pipeline orchestrator (direct and agentic modes)
  phase6/            JSON + PDF intelligence reports
  samples/           A committed example report (PDF + JSON)
  tests/             Pytest suite, including an end-to-end pipeline test
  .github/workflows/ CI: tests on 3.10-3.12 + end-to-end pipeline run
  data/              Generated databases and findings (git-ignored)
  reports/           Generated audit reports (git-ignored)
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
- The audit sends finding descriptions to whichever provider is configured.
  Pick that provider accordingly: free tiers may train on what they receive,
  and `LLM_PROVIDER=ollama` keeps every finding on the machine.
- The test suite never contacts a provider, so CI never sees a key.

---

## Roadmap

- [x] Phase 1: NIST SP 800-53 control database with SQLite/FTS5
- [x] Phase 2: Windows Event Log and AD scanner
- [x] Phase 3: LLM control mapping with confidence scoring
- [x] Phase 4: Gap analysis and CVSS-aligned risk scoring
- [x] Phase 5: LangChain agentic orchestration layer
- [x] Phase 6: JSON and PDF intelligence report generation
- [x] Test suite and GitHub Actions CI (tests on Python 3.10-3.12 plus an end-to-end pipeline run)
- [x] Provider-agnostic model adapter: Claude, Groq, Gemini, OpenRouter, OpenAI or local Ollama
- [x] Synthetic finding generator so the project can be tried without a Windows domain
- [ ] Stretch: ISO 27001 and SOC 2 dual-mapping support

---

## License

MIT License. See [LICENSE](LICENSE) for details.

NIST SP 800-53 data is from the [NIST OSCAL Content Repository](https://github.com/usnistgov/oscal-content) and is in the public domain.
