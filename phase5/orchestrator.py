"""
orchestrator.py
===============
Runs the SecureForGood audit pipeline end to end. A language model does the
control mapping and writes the executive summary in both modes below - there
is no rule-based path.

Modes:

  (default)   Direct pipeline. Runs the six steps in order. The model is
              called for Phase 3 (control mapping) and Phase 6 (executive
              summary). Predictable, one model call per finding.

  --agentic   Agentic pipeline. A LangChain agent is given the same six steps
              as tools and decides the order and retries itself. Needs
              langchain plus a chat integration for your provider.

Pipeline steps:
  1. Windows Security Event Log scan      (Phase 2)
  2. Active Directory scan                (Phase 2)
  3. Merge findings                       (Phase 2)
  4. Map findings to NIST controls        (Phase 3, model)
  5. Compliance gap analysis + risk score (Phase 4)
  6. JSON + PDF report generation         (Phase 6, model writes the summary)

Both modes write two reports: audit_report_<timestamp>.json for technical
teams and audit_report_<timestamp>.pdf for non-technical stakeholders.

Usage:
  python phase5/orchestrator.py --baseline moderate --output reports/
  python phase5/orchestrator.py --provider groq --baseline moderate
  python phase5/orchestrator.py --agentic --baseline moderate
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


def step_generate_findings(profile: str, seed=None, count=None) -> str:
    """
    Stand in for Phases 2's scanners with synthetic findings.

    This is how someone without a domain-joined Windows machine audits a
    plausible organization rather than the one fixed set of mock findings the
    scanners fall back to.
    """
    from phase2.finding_generator import FindingGenerator

    generator = FindingGenerator(profile=profile, seed=seed, count=count)
    findings = generator.generate_dicts()

    out = DATA_DIR / "findings.json"
    _write_json(out, findings)
    detail = f"profile '{profile}'" + (f", seed {seed}" if seed is not None else "")
    return f"Generated {len(findings)} synthetic findings ({detail}) into {out}"


def step_control_mapping(client=None) -> str:
    """Map every finding to NIST SP 800-53 controls using the model."""
    from phase3.control_mapper import ControlMapper

    with open(DATA_DIR / "findings.json", encoding="utf-8") as f:
        findings = json.load(f)

    results = ControlMapper(client=client).map_all(findings)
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


def step_report_generation(output_dir: str = "reports", client=None) -> str:
    """Generate the two reports: structured JSON and a formatted PDF."""
    from phase6.report_generator import ReportGenerator

    generator = ReportGenerator(
        gaps_path=str(DATA_DIR / "gaps.json"),
        output_dir=output_dir,
        client=client,
    )
    paths = generator.generate()
    return f"Reports generated: JSON {paths['json']} | PDF {paths['pdf']}"


# ---------------------------------------------------------------------------
# Direct pipeline (default)
# ---------------------------------------------------------------------------

def run_pipeline(baseline: str = "moderate", output_dir: str = "reports",
                 hours: int = 24, client=None,
                 profile: str | None = None, seed=None, count=None) -> dict:
    """
    Runs the pipeline in order. The model is called in the mapping and report
    steps.

    client: an LLMClient, or anything exposing complete(system, user,
    max_tokens) -> str. Left as None, each phase builds its own from .env.

    profile: generate synthetic findings for that kind of organization instead
    of scanning. The two scan steps and the merge collapse into one generate
    step, so the run is four steps rather than six.

    Returns a dict of step label -> result line.
    """
    if profile:
        steps = [
            ("1/4  Generate findings", lambda: step_generate_findings(profile, seed, count)),
            ("2/4  Control mapping  ", lambda: step_control_mapping(client)),
            ("3/4  Gap analysis     ", lambda: step_gap_analysis(baseline)),
            ("4/4  Report generation", lambda: step_report_generation(output_dir, client)),
        ]
    else:
        steps = [
            ("1/6  Event Log scan   ", lambda: step_event_log_scan(hours)),
            ("2/6  Active Directory ", step_ad_scan),
            ("3/6  Merge findings   ", step_merge_findings),
            ("4/6  Control mapping  ", lambda: step_control_mapping(client)),
            ("5/6  Gap analysis     ", lambda: step_gap_analysis(baseline)),
            ("6/6  Report generation", lambda: step_report_generation(output_dir, client)),
        ]

    results = {}
    for label, fn in steps:
        print(f"\n[{label}] running...")
        message = fn()
        print(f"[{label}] {message}")
        results[label.strip()] = message
    return results


# ---------------------------------------------------------------------------
# Agentic pipeline (--agentic)
# ---------------------------------------------------------------------------

ORCHESTRATOR_SYSTEM = """
You are the SecureForGood Orchestration Agent.

Your job is to autonomously run a full security compliance audit pipeline in this order:
1. Run the Windows Event Log scan
2. Run the Active Directory scan
3. Merge the findings
4. Map the findings to NIST SP 800-53 controls
5. Run compliance gap analysis
6. Generate the final intelligence report

Use the tools provided for each step. After each step, confirm it succeeded before proceeding.
If a step fails, retry once before reporting the error.
When all steps are complete, provide a short summary of the audit results.
"""


def build_orchestrator(llm):
    """
    Wraps the pipeline steps as LangChain tools and returns an AgentExecutor.
    LangChain is imported here rather than at module level so the default
    pipeline does not require it to be installed.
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


def _agent_llm():
    """
    Build the chat model that drives the agent, for the configured provider.
    Separate from phase3/llm_client.py because LangChain needs its own
    integration object rather than a plain completion call.
    """
    provider = (os.getenv("LLM_PROVIDER") or "anthropic").lower()
    model = os.getenv("LLM_MODEL")

    if provider == "anthropic":
        from langchain_anthropic import ChatAnthropic
        return ChatAnthropic(model=model or "claude-opus-5-5", timeout=120, stop=None)

    # Everything else speaks the OpenAI shape; point the client at its base_url.
    from langchain_openai import ChatOpenAI
    from phase3.llm_client import PROVIDERS, LLMConfigError

    if provider not in PROVIDERS:
        raise LLMConfigError(f"Unknown LLM_PROVIDER '{provider}'")

    spec = PROVIDERS[provider]
    api_key = os.getenv(spec["key_env"]) if spec["key_env"] else "not-needed"
    if not api_key:
        raise LLMConfigError(
            f"{spec['key_env']} is not set, so provider '{provider}' cannot run."
        )

    kwargs = {"model": model or spec["model"], "temperature": 0, "api_key": api_key}
    if spec["base_url"]:
        kwargs["base_url"] = spec["base_url"]
    return ChatOpenAI(**kwargs)


def run_agentic_pipeline(baseline: str = "moderate", output_dir: str = "reports") -> str:
    orchestrator = build_orchestrator(_agent_llm())
    task = (
        f"Run the full SecureForGood compliance audit pipeline. "
        f"Use the '{baseline}' NIST baseline and write reports to '{output_dir}'."
    )
    return orchestrator.invoke({"input": task})["output"]


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(description="SecureForGood - audit pipeline orchestrator")
    parser.add_argument("--baseline", type=str, default="moderate",
                        help="NIST baseline: low, moderate, high")
    parser.add_argument("--output", type=str, default="reports",
                        help="Output directory for the JSON and PDF reports")
    parser.add_argument("--hours", type=int, default=24,
                        help="How many hours of event log to scan")
    parser.add_argument("--provider", type=str, default=None,
                        help="Override LLM_PROVIDER for this run (anthropic, groq, gemini, ...)")
    parser.add_argument("--model", type=str, default=None,
                        help="Override the provider's default model")
    parser.add_argument("--agentic", action="store_true",
                        help="Let a LangChain agent drive the six steps instead of running them in order")
    parser.add_argument("--profile", type=str, default=None,
                        help="Audit a synthetic organization instead of scanning: "
                             "small-office, clinic, legal-aid, breached, well-run "
                             "(see: python phase2/finding_generator.py --list-profiles)")
    parser.add_argument("--seed", type=int, default=None,
                        help="Seed for --profile, so the same organization comes back")
    parser.add_argument("--count", type=int, default=None,
                        help="How many synthetic findings to generate with --profile")
    args = parser.parse_args()

    if args.provider:
        os.environ["LLM_PROVIDER"] = args.provider
    if args.model:
        os.environ["LLM_MODEL"] = args.model

    from phase3.llm_client import LLMClient

    client = LLMClient(provider=args.provider, model=args.model)

    print("=" * 72)
    print("  SecureForGood - compliance audit pipeline")
    print(f"  Model: {client.describe()}   Baseline: {args.baseline}   Output: {args.output}")
    print(f"  Mode:  {'agentic (LangChain)' if args.agentic else 'direct'}"
          + (f"   Findings: synthetic ({args.profile})" if args.profile
             else "   Findings: scanned"))
    print("=" * 72)

    if args.agentic:
        output = run_agentic_pipeline(args.baseline, args.output)
        print(f"\n[+] Pipeline complete.\n{output}")
    else:
        run_pipeline(args.baseline, args.output, args.hours, client=client,
                     profile=args.profile, seed=args.seed, count=args.count)
        print("\n[+] Pipeline complete.")


if __name__ == "__main__":
    main()
