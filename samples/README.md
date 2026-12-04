# Sample Output

Real output from a real run, committed so the reports can be read without
installing anything or spending anything on a model.

Both files came out of one pipeline run over the mock findings, with
`gemini-flash-lite-latest` doing the control mapping and writing the executive
summary. Regenerate them with:

```bash
python phase5/orchestrator.py --baseline moderate --output reports/
```

The run behind these files mapped all 8 findings with no mapping errors, and
scored 10 MET / 1 PARTIAL / 147 GAP against the 158-control moderate baseline -
6.3% compliance. A low number is the expected result for an organization that
has never been audited; that is the point of the tool.

The PDF is 12 pages: a cover with the compliance dial, the executive summary and
a how-to-read primer, a chart of the weakest areas, ten priority cards with a
"why this matters" line each, all 20 control families, the full gap table, and a
glossary.

To generate a *different* organization's report rather than this one:

```bash
python phase5/orchestrator.py --profile clinic --seed 42 --output reports/
```

## Where the data comes from

This run used the scanners' built-in **mock findings**, not a real network.
Phase 2 falls back to mock mode whenever it cannot read a live source: no
`pywin32`, no domain controller configured, or - the common case on Windows -
the Security event log refusing an unelevated process. Between them that covers
any machine that is not a domain-joined Windows host running as Administrator.

Every account name, host name and IP address in these files is fictional
sample data. Nothing here describes a real environment.

## Why these are committed but `reports/` is not

`reports/` and `data/` are git-ignored on purpose: a real scan writes live
account names, host names and IP addresses into them, and that output is
sensitive. These two files are safe to publish only because they contain
nothing but mock data.

**Do not copy a real audit run into this folder.**
