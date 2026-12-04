"""
control_mapper.py
=================
Asks a language model to map each security finding to the most relevant
NIST SP 800-53 Rev 5 control IDs, with a confidence score and a one-sentence
rationale for every mapping.

The model is reached through phase3/llm_client.py, so which provider answers
is a .env setting rather than something baked in here.

Responses are cached in SQLite keyed by the finding description, so a re-run
over unchanged findings costs nothing.

Usage:
  python phase3/control_mapper.py --input data/findings.json --output data/mapped.json
"""

import json
import hashlib
import sqlite3
import argparse
from pathlib import Path

from dotenv import load_dotenv

try:
    from .prompt_templates import SYSTEM_PROMPT, build_mapping_prompt
    from .llm_client import LLMClient, parse_json_response
except ImportError:  # pragma: no cover - script-style fallback
    from prompt_templates import SYSTEM_PROMPT, build_mapping_prompt
    from llm_client import LLMClient, parse_json_response

load_dotenv()

CACHE_DB = "data/mapping_cache.db"

MIN_CONFIDENCE = 0.5
MAX_CONTROLS_PER_FINDING = 3


# ---------------------------------------------------------------------------
# SQLite cache layer
# ---------------------------------------------------------------------------

class MappingCache:
    """
    Caches model responses keyed by a hash of the finding description.
    Avoids paying twice for identical findings across runs.
    """

    def __init__(self, db_path: str = CACHE_DB):
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(db_path)
        self.conn.execute("""
            CREATE TABLE IF NOT EXISTS cache (
                hash TEXT PRIMARY KEY,
                finding_id TEXT,
                model TEXT,
                response TEXT,
                created_at TEXT DEFAULT (datetime('now'))
            )
        """)
        self.conn.commit()

    def _hash(self, description: str, model: str) -> str:
        # The model is part of the key: a different model is a different answer.
        return hashlib.sha256(f"{model}\n{description}".encode()).hexdigest()

    def get(self, description: str, model: str) -> dict | None:
        row = self.conn.execute(
            "SELECT response FROM cache WHERE hash = ?",
            (self._hash(description, model),)
        ).fetchone()
        return json.loads(row[0]) if row else None

    def set(self, description: str, model: str, response: dict) -> None:
        self.conn.execute(
            "INSERT OR REPLACE INTO cache (hash, finding_id, model, response) VALUES (?, ?, ?, ?)",
            (self._hash(description, model), response.get("finding_id", ""),
             model, json.dumps(response))
        )
        self.conn.commit()

    def close(self):
        self.conn.close()


# ---------------------------------------------------------------------------
# Control mapper
# ---------------------------------------------------------------------------

class ControlMapper:
    """
    Sends each finding to the model and returns structured control mappings.

    client: pass one to use a specific LLMClient, or anything exposing
    complete(system, user, max_tokens) -> str. The test suite passes a stub,
    which is why nothing here constructs a provider client directly when one
    is supplied.
    """

    def __init__(self, client=None, cache: MappingCache | None = None):
        self.client = client if client is not None else LLMClient()
        self.cache = cache if cache is not None else MappingCache()

    # ------------------------------------------------------------------

    @property
    def model(self) -> str:
        return getattr(self.client, "model", "unknown-model")

    def _clean(self, finding_id: str, payload: dict) -> dict:
        """
        Keep the model honest: drop controls below the confidence floor, cap
        the count, sort by confidence, and make sure the finding_id is ours
        rather than whatever the model echoed back.
        """
        controls = []
        for mapping in payload.get("mapped_controls", []):
            control_id = str(mapping.get("control_id", "")).strip().upper()
            if not control_id:
                continue
            try:
                confidence = float(mapping.get("confidence", 0.0))
            except (TypeError, ValueError):
                confidence = 0.0
            if confidence < MIN_CONFIDENCE:
                continue
            controls.append({
                "control_id": control_id,
                "confidence": round(min(confidence, 1.0), 2),
                "rationale": str(mapping.get("rationale", "")).strip(),
            })

        controls.sort(key=lambda m: (-m["confidence"], m["control_id"]))

        # De-duplicate, keeping the highest confidence for each control.
        seen: set[str] = set()
        unique = []
        for mapping in controls:
            if mapping["control_id"] in seen:
                continue
            seen.add(mapping["control_id"])
            unique.append(mapping)

        return {
            "finding_id": finding_id,
            "mapped_controls": unique[:MAX_CONTROLS_PER_FINDING],
            "model": self.model,
        }

    def map_finding(self, finding: dict) -> dict:
        """Map a single finding to NIST controls. Uses the cache if available."""
        finding_id = finding.get("finding_id", "UNKNOWN")
        description = finding.get("description", "")

        cached = self.cache.get(description, self.model)
        if cached:
            print(f"  [cache] {finding_id}")
            return cached

        raw = self.client.complete(
            system=SYSTEM_PROMPT,
            user=build_mapping_prompt(finding),
            max_tokens=700,
        )

        try:
            result = self._clean(finding_id, parse_json_response(raw))
        except ValueError as exc:
            # One bad response must not sink the audit: record it and move on.
            print(f"  [warn]  {finding_id} - unparseable response, skipping")
            return {
                "finding_id": finding_id,
                "mapped_controls": [],
                "model": self.model,
                "error": str(exc),
            }

        controls = ", ".join(m["control_id"] for m in result["mapped_controls"])
        print(f"  [model] {finding_id} -> {controls or 'no controls above threshold'}")

        self.cache.set(description, self.model, result)
        return result

    def map_all(self, findings: list[dict]) -> list[dict]:
        """Map a list of findings. Returns a list of mapping results."""
        label = self.client.describe() if hasattr(self.client, "describe") else self.model
        print(f"[*] Mapping {len(findings)} findings to NIST SP 800-53 controls ({label})...")
        results = [self.map_finding(f) for f in findings]
        self.cache.close()

        mapped = sum(1 for r in results if r["mapped_controls"])
        print(f"[+] Mapping complete. {mapped}/{len(results)} findings mapped to at least one control.")
        return results


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(description="SecureForGood - LLM control mapper")
    parser.add_argument("--input",    type=str, default="data/findings.json", help="Input findings JSON")
    parser.add_argument("--output",   type=str, default="data/mapped.json",   help="Output mapped findings JSON")
    parser.add_argument("--provider", type=str, default=None,
                        help="Override LLM_PROVIDER for this run (anthropic, groq, gemini, ...)")
    parser.add_argument("--model",    type=str, default=None,
                        help="Override the provider's default model")
    args = parser.parse_args()

    with open(args.input, encoding="utf-8") as f:
        findings = json.load(f)

    mapper = ControlMapper(client=LLMClient(provider=args.provider, model=args.model))
    results = mapper.map_all(findings)

    output_path = Path(args.output)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2)

    print(f"[+] Mapped findings written to {output_path}")


if __name__ == "__main__":
    main()
