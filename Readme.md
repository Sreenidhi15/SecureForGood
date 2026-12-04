# SecureForGood

**Automated NIST SP 800-53 compliance auditing for organizations that cannot afford a consultant.**

Scans Windows security configuration, has a language model map each finding to the NIST controls it bears on, measures the gap against a baseline, and produces two reports from every run: structured JSON for technical teams, and a plain-English PDF for directors and boards.

[![Python](https://img.shields.io/badge/Python-3.10%2B-blue?logo=python)](https://www.python.org/)
[![NIST SP 800-53](https://img.shields.io/badge/NIST-SP%20800--53%20Rev%205-green)](https://csrc.nist.gov/publications/detail/sp/800-53/rev-5/final)
[![LangChain](https://img.shields.io/badge/LangChain-Agentic-orange)](https://www.langchain.com/)
[![CI](https://github.com/Sreenidhi15/SecureForGood/actions/workflows/ci.yml/badge.svg)](https://github.com/Sreenidhi15/SecureForGood/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

[Sample report (PDF)](samples/sample_audit_report.pdf) &nbsp;|&nbsp; [Sample report (JSON)](samples/sample_audit_report.json) &nbsp;|&nbsp; [Try it without a Windows domain](#try-it-without-a-windows-domain)

---

## The problem

Nonprofits, legal aid offices, community health clinics and small public agencies handle sensitive data every day: donor records, case files, health information, immigration documents. Most have no security team, no compliance budget, and no way to know whether their systems meet a recognised standard.

A professional audit costs tens of thousands of dollars. The organizations that most need one are the least able to buy it. This makes that audit free, repeatable, and comprehensible to the person who has to act on it.

---

## What it does

- **Scans** Windows Security Event Logs and Active Directory for the configuration weaknesses an auditor would look for
- **Maps** each finding to NIST SP 800-53 Rev 5 controls with a confidence score and a stated rationale, using a language model rather than keyword rules
- **Measures** the result against a low, moderate or high baseline, scoring every gap on a CVSS-aligned scale
- **Explains** it twice over: a JSON report for whoever will fix it, and a PDF written for whoever has to approve the work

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

## How it works

### Phase 1 — NIST control database

Downloads and parses the official NIST SP 800-53 Rev 5 OSCAL JSON, storing 1,196 controls in SQLite with FTS5 full-text search. Every later phase reads control titles and text from here, so the report quotes NIST's own wording rather than a paraphrase.

```
phase1/nist_parser.py
```

### Phase 2 — Windows security scanner

Reads Windows Security Event Logs and Active Directory configuration and normalises what it finds into a single `Finding` schema. Covers failed logons (4625), privilege escalation (4672), audit policy changes (4719), account lockouts (4740), password policy, and privileged group membership.

On any machine that is not a domain-joined Windows host, the scanners fall back to mock findings so the pipeline still runs.

```
phase2/
  event_log_scanner.py
  ad_scanner.py
  finding_generator.py   # synthetic findings - see below
  finding_schema.py
```

### Phase 3 — Control mapper

A language model reads each finding and identifies the NIST controls it bears on, returning a confidence score from 0.0 to 1.0 and a written rationale for each mapping.

**This is the only mapping path; there is no rule-based fallback.** Keyword rules cannot read a finding nobody wrote a rule for, which is precisely the case an audit tool exists to catch, and a compliance mapping that silently degrades is more dangerous than one that fails loudly.

The mapper does not trust the model's output wholesale. On top of whatever comes back:

- The `finding_id` always comes from the scanner, never from the model's reply, so a confused response cannot corrupt the gap analysis
- Control IDs are upper-cased, de-duplicated at the highest confidence, and capped at three per finding
- Mappings below 0.5 confidence are dropped; confidence is clamped to 1.0
- An unparseable reply records an error against that finding and the audit continues. Failures are never cached, so they are retried on the next run
- Successful mappings are cached in SQLite, keyed by model *and* finding text, so re-running an unchanged audit costs nothing

```
phase3/
  llm_client.py          # one provider-agnostic complete() surface
  control_mapper.py      # prompt, normalisation, SQLite response cache
  prompt_templates.py
```

### Phase 4 — Gap analyzer

Compares the mapped findings against the required-control baseline and classifies every control as in place, partly in place, or without evidence. Each gap carries NIST's official title, the finding IDs that evidence it, a CVSS-aligned risk score, and one plain-English remediation sentence. A ranked `priorities` list names the ten things to fix first.

```
phase4/
  gap_analyzer.py        # evidence matching, status, priorities
  risk_scorer.py         # CVSS-aligned score per gap
  remediation.py         # plain-English "what to do" per control
  baseline_profiles.py   # low / moderate / high control sets
```

### Phase 5 — Orchestration

Runs Phases 2 to 6 end to end. The default executes the steps in order; `--agentic` hands the same steps to a LangChain agent that sequences them itself.

```
phase5/orchestrator.py
```

### Phase 6 — Report generator

The model writes the executive summary, plus one "why this matters" sentence per priority action — a concrete consequence rather than a restatement of the requirement. Both come from two calls for the whole report, not one per item.

Both formats render from the same gap report. The PDF is built to be read in layers by someone who has never seen a compliance report before:

| Section | What it does |
|---|---|
| Cover | The compliance score as a dial, and a plain statement that a low score is the normal starting point |
| Executive summary | Three paragraphs of prose, beside a primer on what the statuses and the risk score actually mean |
| Where the weaknesses are | A bar chart of the areas with the most unmet requirements |
| What to fix first | Ten cards: rank, risk, the control in plain language, why it matters, what to do |
| Compliance by area | All 20 NIST control families, weakest first, each with a one-line description |
| Full detail | Every unmet control, for the technical reader |
| Glossary | Control, baseline, status, confidence and risk score, defined in plain terms |

An empty executive summary raises an error rather than producing a blank page. A failure to produce the "why this matters" lines does not: the report drops them and keeps the audit, which cost real API calls to produce.

```
phase6/report_generator.py
```

---

## Try it without a Windows domain

The scanners' fallback is a fixed set of eight mock findings, which means every clone of this repository would otherwise produce the identical audit forever — and you could not tell whether the mapping was doing real work or replaying one memorised example.

`finding_generator.py` invents a plausible organization instead. Five profiles, each a different kind of operation, seeded so any of them can be reproduced exactly:

```bash
python phase2/finding_generator.py --list-profiles
python phase5/orchestrator.py --profile clinic --seed 42 --output reports/
```

| Profile | What it simulates |
|---|---|
| `small-office` | A ten-person nonprofit office. Ordinary neglect, no attack |
| `clinic` | A community health clinic: shared kiosks, high staff turnover |
| `legal-aid` | A legal aid office holding case files. Tight on staff and budget |
| `breached` | An attack in progress. Noisy and urgent |
| `well-run` | A well-managed office: few findings, mostly minor |

Every address it emits comes from a range IANA reserves for documentation — 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24 (RFC 5737). None of them can be routed, so none can ever belong to a real organization, and generated findings are therefore safe to commit, paste into an issue, or send to a model. Private ranges like 192.168.x are deliberately excluded for the opposite reason: they look local and harmless, so a reader cannot tell them from their own network.

---

## Choosing a model provider

Phases 3 and 6 reach the model through one adapter, `phase3/llm_client.py`, so the provider is a setting rather than a rewrite. Set `LLM_PROVIDER` in `.env`:

| `LLM_PROVIDER` | Default model | Key from | Notes |
|---|---|---|---|
| `anthropic` *(default)* | `claude-opus-5-5` | [platform.claude.com](https://platform.claude.com) | Paid. API billing is separate from a Claude.ai subscription — a Pro, Team or Education seat does **not** include it |
| `groq` | `llama-3.3-70b-versatile` | [console.groq.com/keys](https://console.groq.com/keys) | Free tier, no card required. The recommended way to develop against this project |
| `gemini` | `gemini-flash-lite-latest` | [aistudio.google.com/apikey](https://aistudio.google.com/apikey) | Free tier, any Google account. The *lite* model deliberately: on the free tier the full Flash models return `503` immediately, having no free capacity |
| `openrouter` | `meta-llama/llama-3.3-70b-instruct` | [openrouter.ai/keys](https://openrouter.ai/keys) | Many models behind one key |
| `openai` | `gpt-4o` | [platform.openai.com](https://platform.openai.com/api-keys) | Paid |
| `ollama` | `llama3.1` | — | Runs locally. No key, no network, nothing leaves the machine |

`LLM_MODEL` overrides the model for whichever provider is selected; `--provider` and `--model` override both for a single run.

### Why these defaults

A full audit is about nine model calls, so the cost difference between the cheapest and most capable model available is a fraction of a cent. Cost is therefore not the constraint, and the default is chosen on accuracy instead: mapping a finding to the right control is a judgment call, and a wrong mapping propagates silently into the gap analysis, the risk ranking and the board's to-do list. Spending a cent rather than a tenth of a cent to get that right is the correct trade for a document someone will act on.

Groq is the recommendation for development because its free tier is generous enough (roughly 1,000 requests a day) to re-run the pipeline as often as you like while working on it. `ollama` exists for the organization whose findings cannot leave the building at all, at the cost of running a model yourself.

Model names move, particularly on the free providers. If a run reports that a model does not exist, check the provider's current list and set `LLM_MODEL` rather than editing the table above.

> **Before pointing this at a real network.** Free tiers generally reserve the right to train on what you send them, and a finding contains live account names, host names and IP addresses. Develop against a free provider using generated or mock findings; use a paid endpoint — or `ollama`, which sends nothing anywhere — for a real environment.

### Reliability

Free endpoints rate-limit and shed load as a matter of routine, and nine sequential calls give them nine chances to do it. The adapter retries `408`, `429` and `5xx` responses, along with timeouts, using exponential backoff. A `400` is never retried, since it will fail identically every time, and `401`, `403` and `404` are translated into a message naming the environment variable or the model to change rather than surfacing a bare status code.

---

## Tech stack

| Layer | Technology |
|---|---|
| Language | Python 3.10+ |
| Compliance data | NIST SP 800-53 Rev 5 OSCAL JSON (public domain) |
| Database | SQLite with FTS5 full-text search |
| Model access | Claude by default; Groq, Gemini, OpenRouter, OpenAI or local Ollama through one adapter |
| Agent framework | LangChain |
| Windows scanning | pywin32, ldap3 |
| PDF generation | ReportLab |
| Data validation | Pydantic |

---

## Getting started

### Prerequisites

- Python 3.10 or later
- An API key for one of the providers above, for Phases 3 and 6
- Windows 10/11 or Windows Server, only for live scanning — every other mode runs anywhere

### Installation

```bash
git clone https://github.com/Sreenidhi15/SecureForGood.git
cd SecureForGood

python -m venv venv
venv\Scripts\activate

pip install -r requirements.txt
```

Copy `.env.example` to `.env` and add a key for your chosen provider. `.env` is git-ignored; never commit a real key, and use a read-only service account for the optional Active Directory settings.

To run only the test suite, the smaller dependency set is enough — no provider SDK, no LangChain, no Windows packages:

```bash
pip install -r requirements-dev.txt
```

### Build the control database

```bash
python phase1/nist_parser.py --refresh
python phase1/nist_parser.py --lookup AC-2
python phase1/nist_parser.py --search "account management"
```

### Run an audit

```bash
# Scan this machine and audit it
python phase5/orchestrator.py --baseline moderate --output reports/

# Audit a synthetic organization instead - works anywhere
python phase5/orchestrator.py --profile breached --seed 7 --output reports/

# Override the provider for one run
python phase5/orchestrator.py --provider groq --output reports/

# Let a LangChain agent sequence the steps
python phase5/orchestrator.py --agentic --output reports/
```

Every run writes both `reports/audit_report_<timestamp>.json` and the matching `.pdf`.

### Run the tests

```bash
python -m pytest
```

129 tests covering the provider adapter and its retry policy, the finding schema, the scanners' mock mode, the synthetic generator, the control mapper's normalisation and caching, risk scoring, remediation guidance, gap analysis, and an end-to-end pipeline run asserting that both report formats appear and that the PDF is a real PDF.

The suite is hermetic: it injects a stub in place of the model, so it needs no API key, no network and no Windows dependency, and costs nothing to run. CI runs it on Python 3.10, 3.11 and 3.12.

---

## Sample output

A complete report from a real run is committed under [`samples/`](samples/) — both the [PDF](samples/sample_audit_report.pdf) and the [JSON](samples/sample_audit_report.json), generated from the scanners' mock findings with `gemini-flash-lite-latest`.

**Finding — Phase 2**

```json
{
  "finding_id": "EVT-4625-001",
  "event_id": 4625,
  "severity": "HIGH",
  "description": "Failed logon attempt by account 'svc_backup' from 192.168.1.105"
}
```

**Control mapping — Phase 3**

```json
{
  "control_id": "AC-7",
  "title": "Unsuccessful Logon Attempts",
  "confidence": 0.93,
  "rationale": "Repeated failed authentication is the condition AC-7 exists to limit."
}
```

**Gap entry — Phase 4**

```json
{
  "control_id": "AC-7",
  "title": "Unsuccessful Logon Attempts",
  "status": "MET",
  "confidence": 0.93,
  "risk_score": 0.5,
  "risk_level": "LOW",
  "evidence": ["EVT-4625-001", "EVT-4740-001", "BF-001"],
  "recommendation": "In place - keep it that way: lock an account automatically after five failed sign-in attempts."
}
```

**Run summary — Phase 5**

```
[4/6  Control mapping  ] 8 findings mapped. Written to data/mapped.json
[5/6  Gap analysis     ] MET: 10 | PARTIAL: 1 | GAP: 147 | Compliance: 6.3%
[6/6  Report generation] reports/audit_report_20261204_021414.pdf
```

A compliance figure in single digits is the expected result for an organization that has never been audited. Reporting it honestly, and then naming the ten things that move it most, is the purpose of the tool.

---

## Repository layout

```
SecureForGood/
  phase1/            NIST SP 800-53 catalog -> SQLite + FTS5
  phase2/            Event Log and AD scanners, synthetic finding generator
  phase3/            Provider adapter and LLM control mapper
  phase4/            Gap analysis, risk scoring, remediation guidance
  phase5/            Pipeline orchestrator (direct and agentic)
  phase6/            JSON and PDF report generation
  samples/           A committed example report (PDF + JSON)
  tests/             Pytest suite, including an end-to-end pipeline test
  .github/workflows/ CI: tests on 3.10-3.12 plus an end-to-end run
  data/              Generated databases and findings (git-ignored)
  reports/           Generated audit reports (git-ignored)
```

---

## Security notes

- `.env` is git-ignored and `.env.example` ships only placeholders. No key, password or domain name belongs in this repository.
- The Active Directory scanner needs read access only. Point it at a read-only service account, never a Domain Admin.
- A real scan writes live account names, host names and IP addresses into `data/` and `reports/`. Both are git-ignored for that reason; treat their contents as sensitive.
- The audit sends finding descriptions to whichever provider is configured. Choose it accordingly: free tiers may train on what they receive, and `LLM_PROVIDER=ollama` keeps every finding on the machine.
- The test suite never contacts a provider, so CI never needs a key.

---

## Roadmap

- [x] NIST SP 800-53 control database with SQLite and FTS5
- [x] Windows Event Log and Active Directory scanners
- [x] LLM control mapping with confidence scoring and response caching
- [x] Gap analysis with CVSS-aligned risk scoring
- [x] LangChain agentic orchestration
- [x] JSON and PDF report generation
- [x] Provider-agnostic model adapter with retry and backoff
- [x] Synthetic finding generator, so the project can be tried without a Windows domain
- [x] Test suite and GitHub Actions CI across Python 3.10 to 3.12
- [ ] ISO 27001 and SOC 2 dual mapping

---

## License

MIT. See [LICENSE](LICENSE).

NIST SP 800-53 data comes from the [NIST OSCAL Content Repository](https://github.com/usnistgov/oscal-content) and is in the public domain.
