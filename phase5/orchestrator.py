"""
orchestrator.py
===============
Runs the SecureForGood audit pipeline end to end.

Two execution modes, same six steps:

  --offline   Deterministic pipeline. Calls each phase directly in order,
              uses the rule-based control mapper and the template report
              writer. No API key, no network, no data leaves the machine.
              This is what CI runs and what demos should use.

  (default)   Agentic pipeline. A LangChain agent is given the same six
              steps as tools and decides the order and retries itself,
              using GPT-4 for control mapping and the narrative summary.

Pipeline steps:
  1. Windows Security Event Log scan      (Phase 2)
  2. Active Directory scan                (Phase 2)
  3. Merge findings                       (Phase 2)
  4. Map findings to NIST controls        (Phase 3)
  5. Compliance gap analysis + risk score (Phase 4)
  6. JSON + PDF report generation         (Phase 6)

Usage:
  python phase5/orchestrator.py --offline --baseline moderate --output reports/
  python phase5/orchestrator.py --baseline moderate --output reports/
"""

import json
import argparse
import sys
import os
from pathlib import Path

# Add the repository root to sys.path so "phase2.*", "phase3.*" etc. import
# cleanly whether this file is run as a script or imported as a module.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from dotenv import load_dotenv

load_dotenv()

DATA_DIR = Path("data")


# ---------------------------------------------------------------------------
# Pipeline steps - plain functions, independent of LangChain
# ---------------------------------------------------------------------------

def _write_json(path: Path, payload) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, default=str)


def step_event_log_scan(hours: int = 24) -> str:
    """Scan the Windows Security Event Log for the past N hours."""
    from phase2.event_log_scanner import EventLogScanner

    findings = EventLogScanner(hours=hours).scan()
    out = DATA_DIR / "findings_evtlog.json"
    _write_json(out, [f.model_dump(mode="json") for f in findings])
    return f"Event log scan complete. {len(findings)} findings written to {out}"


def step_ad_scan() -> str:
    """Scan Active Directory for security configuration issues."""
    from phase2.ad_scanner import ADScanner

    findings = ADScanner().scan()
    out = DATA_DIR / "findings_ad.json"
    _write_json(out, [f.model_dump(mode="json") for f in findings])
    return f"AD scan complete. {len(findings)} findings written to {out}"


def step_merge_findings() -> str:
    """Merge the event log and AD findings into a single file."""
    combined = []
    for name in ("findings_evtlog.json", "findings_ad.json"):
        path = DATA_DIR / name
        if path.exists():
            with open(path, encoding="utf-8") as f:
                combined.extend(json.load(f))

    out = DATA_DIR / "findings.json"
    _write_json(out, combined)
    return f"Merged {len(combined)} total findings into {out}"


def step_control_mapping(offline: bool = False) -> str:
    """Map every finding to NIST SP 800-53 controls."""
    from phase3.control_mapper import ControlMapper

    with open(DATA_DIR / "findings.json", encoding="utf-8") as f:
        findings = json.load(f)

    results = ControlMapper(offline=offline).map_all(findings)
    out = DATA_DIR / "mapped.json"
    _write_json(out, results)
    return f"Control mapping complete. {len(results)} findings mapped. Written to {out}"


def step_gap_analysis(baseline: str = "moderate") -> str:
    """Run the compliance gap analysis against a NIST baseline."""
    from phase4.gap_analyzer import GapAnalyzer

    with open(DATA_DIR / "mapped.json", encoding="utf-8") as f:
        mapped = json.load(f)

    report = GapAnalyzer(baseline=baseline).analyze(mapped)
    out = DATA_DIR / "gaps.json"
    _write_json(out, report)

    s = report["summary"]
    return (
        f"Gap analysis complete. MET: {s['met']} | PARTIAL: {s['partial']} | "
        f"GAP: {s['gap']} | Compliance: {s['compliance_pct']}%. Written to {out}"
    )


def step_report_generation(output_dir: str = "reports", offline: bool = False) -> str:
    """Generate the final JSON and PDF intelligence report."""
    from phase6.report_generator import ReportGenerator

    generator = ReportGenerator(
        gaps_path=str(DATA_DIR / "gaps.json"),
        output_dir=output_dir,
        offline=offline,
    )
    paths = generator.generate()
    return f"Reports generated: {paths}"


# ---------------------------------------------------------------------------
# Deterministic pipeline (--offline)
# ---------------------------------------------------------------------------

def run_offline_pipeline(baseline: str = "moderate", output_dir: str = "reports",
                         hours: int = 24) -> dict:
    """
    Runs all six steps in order with no LLM involved. Returns a dict of
    step name -> result line, and prints a numbered progress log.
    """
    steps = [
        ("1/6  Event Log scan   ", lambda: step_event_log_scan(hours)),
        ("2/6  Active Directory ", step_ad_scan),
        ("3/6  Merge findings   ", step_merge_findings),
        ("4/6  Control mapping  ", lambda: step_control_mapping(offline=True)),
        ("5/6  Gap analysis     ", lambda: step_gap_analysis(baseline)),
        ("6/6  Report generation", lambda: step_report_generation(output_dir, offline=True)),
    ]

    results = {}
    for label, fn in steps:
        print(f"\n[{label}] running...")
        message = fn()
        print(f"[{label}] {message}")
        results[label.strip()] = message
    return results


# ---------------------------------------------------------------------------
# Agentic pipeline (LangChain + GPT-4)
# ---------------------------------------------------------------------------

ORCHESTRATOR_SYSTEM = """
You are the SecureForGood Orchestration Agent.

Your job is to autonomously run a full security compliance audit pipeline in this order:
1. Run the Windows Event Log scan
2. Run the Active Directory scan
3. Merge the findings
4. Run GPT-4 control mapping
5. Run compliance gap analysis
6. Generate the final intelligence report

Use the tools provided for each step. After each step, confirm it succeeded before proceeding.
If a step fails, retry once before reporting the error.
When all steps are complete, provide a short summary of the audit results.
"""


def build_orchestrator(llm):
    """
    Wraps the pipeline steps as LangChain tools and returns an AgentExecutor.
    LangChain is imported here rather than at module level so that --offline
    runs do not require langchain to be installed.
    """
    from langchain.agents import AgentExecutor, create_openai_tools_agent
    from langchain.tools import tool
    from langchain_core.prompts import ChatPromptTemplate, MessagesPlaceholder

    tools = [
        tool(step_event_log_scan),
        tool(step_ad_scan),
        tool(step_merge_findings),
        tool(step_control_mapping),
        tool(step_gap_analysis),
        tool(step_report_generation),
    ]

    prompt = ChatPromptTemplate.from_messages([
        ("system", ORCHESTRATOR_SYSTEM),
        ("human", "{input}"),
        MessagesPlaceholder("agent_scratchpad"),
    ])

    agent = create_openai_tools_agent(llm, tools, prompt)
    return AgentExecutor(agent=agent, tools=tools, verbose=True, max_iterations=15)


def run_agentic_pipeline(baseline: str = "moderate", output_dir: str = "reports") -> str:
    from langchain_openai import ChatOpenAI

    api_key = os.getenv("OPENAI_API_KEY")
    if not api_key:
        raise EnvironmentError(
            "OPENAI_API_KEY not set in .env. Run with --offline to use the "
            "deterministic pipeline instead."
        )

    llm = ChatOpenAI(model=os.getenv("OPENAI_MODEL", "gpt-4"), temperature=0)
    orchestrator = build_orchestrator(llm)

    task = (
        f"Run the full SecureForGood compliance audit pipeline. "
        f"Use the '{baseline}' NIST baseline and write reports to '{output_dir}'."
    )
    result = orchestrator.invoke({"input": task})
    return result["output"]


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(description="SecureForGood - audit pipeline orchestrator")
    parser.add_argument("--baseline", type=str, default="moderate",
                        help="NIST baseline: low, moderate, high")
    parser.add_argument("--output", type=str, default="reports",
                        help="Output directory for reports")
    parser.add_argument("--hours", type=int, default=24,
                        help="How many hours of event log to scan")
    parser.add_argument("--offline", action="store_true",
                        help="Run the deterministic pipeline: no API key, no network calls")
    args = parser.parse_args()

    mode = "offline / deterministic" if args.offline else "agentic / GPT-4"
    print("=" * 72)
    print("  SecureForGood - compliance audit pipeline")
    print(f"  Mode: {mode}   Baseline: {args.baseline}   Output: {args.output}")
    print("=" * 72)

    if args.offline:
        run_offline_pipeline(args.baseline, args.output, args.hours)
        print("\n[+] Pipeline complete.")
    else:
        output = run_agentic_pipeline(args.baseline, args.output)
        print(f"\n[+] Pipeline complete.\n{output}")


if __name__ == "__main__":
    main()
