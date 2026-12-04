# Sample Output

Real output from a real run, committed so the reports can be read without
installing anything or spending anything on a model.

Both files came out of one pipeline run over the mock findings. Regenerate them
with:

```bash
python phase5/orchestrator.py --baseline moderate --output reports/
```

> These two files were produced before the control mapping became model-only,
> so the control IDs in them came from the rule-based mapper that the project
> has since removed. The report *structure* - every field, both formats, the
> PDF layout - is exactly what a run produces today; only the mapping
> rationales now come from a model instead of keyword rules. They are kept
> because they can be read without an API key.

| File | What it is |
|---|---|
| [`sample_audit_report.pdf`](sample_audit_report.pdf) | The PDF written for nonprofit directors and board members: executive summary, compliance scorecard, priority remediation list, and the full gap table with color-coded risk levels. |
| [`sample_audit_report.json`](sample_audit_report.json) | The same audit as structured data for technical teams: every required control with its status, confidence, evidence, risk score and recommendation. |

## Where the data comes from

This run used the scanners' built-in **mock findings**, not a real network.
Phase 2 falls back to mock mode when `pywin32` is unavailable or no domain
controller is configured, which is what happens on any machine that is not a
domain-joined Windows host.

Every account name, host name and IP address in these files is fictional
sample data. Nothing here describes a real environment.

## Why these are committed but `reports/` is not

`reports/` and `data/` are git-ignored on purpose: a real scan writes live
account names, host names and IP addresses into them, and that output is
sensitive. These two files are safe to publish only because they contain
nothing but mock data.

**Do not copy a real audit run into this folder.**
