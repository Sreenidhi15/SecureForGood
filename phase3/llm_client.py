"""
llm_client.py
=============
One place where SecureForGood talks to a language model.

Phases 3 and 6 both need a model: Phase 3 reasons over each finding to pick
NIST controls, Phase 6 writes the executive summary. Rather than hard-wiring
one vendor into both, they go through the thin adapter here.

Providers
---------
anthropic   (default)  Claude, via the official anthropic SDK.
groq                   GroqCloud - free tier, no card, OpenAI-compatible.
gemini                 Google AI Studio, via its OpenAI-compatible endpoint.
openrouter             OpenRouter, OpenAI-compatible.
openai                 OpenAI.
ollama                 A model running locally, OpenAI-compatible.

Everything except Claude speaks OpenAI's chat-completions shape, so they all
share one code path with a different base_url.

Configuration lives in .env:

    LLM_PROVIDER=anthropic
    LLM_MODEL=                 # optional, overrides the provider default
    ANTHROPIC_API_KEY=...      # or GROQ_API_KEY / GEMINI_API_KEY / ...

A note on where your data goes
------------------------------
Findings carry real account names, host names and IP addresses. Free tiers
generally reserve the right to train on what you send them; Google says so
explicitly for the AI Studio free tier. Use a free provider to develop
against, and a paid endpoint for anything describing a real network.
"""

from __future__ import annotations

import json
import os
import re
import time

# ---------------------------------------------------------------------------
# Retry policy
# ---------------------------------------------------------------------------
# Free tiers rate-limit (429) and shed load (503) as a matter of routine, and
# an audit is a batch of nine or so calls, so one transient refusal must not
# throw away the whole run. These statuses are retried with exponential
# backoff; everything else fails immediately, because a 400 or a 404 will fail
# identically no matter how many times it is sent.

MAX_ATTEMPTS = 4
BACKOFF_SECONDS = 2.0
RETRY_STATUS = frozenset({408, 429, 500, 502, 503, 504})

# A timeout or a dropped connection carries no status code at all, so status
# alone would let the most ordinary transient failure through unretried.
# Matched by class name to avoid importing a provider SDK just to catch it.
RETRY_EXCEPTIONS = frozenset({
    "APITimeoutError", "APIConnectionError", "APIConnectionTimeoutError",
    "InternalServerError", "RateLimitError", "ConnectionError", "TimeoutError",
})

# These mean the configuration is wrong, not that the provider is busy.
CONFIG_STATUS = frozenset({401, 403, 404})

# How long one request may take before it is treated as a timeout. The SDK
# default is ten minutes, which for a nine-call batch means a single wedged
# request can hang the whole audit well past anyone's patience.
REQUEST_TIMEOUT_SECONDS = 90.0

# ---------------------------------------------------------------------------
# Provider table
# ---------------------------------------------------------------------------
# Model names move around, especially on the free providers. Check the
# provider's own model list if a request comes back with "model not found",
# and override with LLM_MODEL rather than editing this table.

PROVIDERS: dict[str, dict[str, str]] = {
    "anthropic": {
        "kind": "anthropic",
        "model": "claude-opus-5-5",
        "key_env": "ANTHROPIC_API_KEY",
        "base_url": "",
        "console": "https://platform.claude.com",
    },
    "groq": {
        "kind": "openai",
        "model": "llama-3.3-70b-versatile",
        "key_env": "GROQ_API_KEY",
        "base_url": "https://api.groq.com/openai/v1",
        "console": "https://console.groq.com",
    },
    "gemini": {
        "kind": "openai",
        # The lite alias on purpose: on the AI Studio free tier the full Flash
        # models answer 503 immediately - there is no free capacity for them -
        # while the lite ones serve normally. Override with LLM_MODEL if you
        # are on a paid Google project.
        "model": "gemini-flash-lite-latest",
        "key_env": "GEMINI_API_KEY",
        "base_url": "https://generativelanguage.googleapis.com/v1beta/openai/",
        "console": "https://aistudio.google.com",
    },
    "openrouter": {
        "kind": "openai",
        "model": "meta-llama/llama-3.3-70b-instruct",
        "key_env": "OPENROUTER_API_KEY",
        "base_url": "https://openrouter.ai/api/v1",
        "console": "https://openrouter.ai",
    },
    "openai": {
        "kind": "openai",
        "model": "gpt-4o",
        "key_env": "OPENAI_API_KEY",
        "base_url": "",
        "console": "https://platform.openai.com",
    },
    "ollama": {
        "kind": "openai",
        "model": "llama3.1",
        "key_env": "",                      # local, no key needed
        "base_url": "http://localhost:11434/v1",
        "console": "https://ollama.com",
    },
}

DEFAULT_PROVIDER = "anthropic"


class LLMConfigError(RuntimeError):
    """Raised when the configured provider cannot be used as set up."""


# ---------------------------------------------------------------------------
# Client
# ---------------------------------------------------------------------------

class LLMClient:
    """
    A single `complete()` call over whichever provider is configured.

    Tests pass their own object instead of constructing this, so the suite
    never needs a key or a network (see tests/conftest.py).
    """

    def __init__(self, provider: str | None = None, model: str | None = None):
        self.provider = (provider or os.getenv("LLM_PROVIDER") or DEFAULT_PROVIDER).lower()

        if self.provider not in PROVIDERS:
            raise LLMConfigError(
                f"Unknown LLM_PROVIDER '{self.provider}'. "
                f"Choose one of: {', '.join(sorted(PROVIDERS))}"
            )

        spec = PROVIDERS[self.provider]
        self.kind = spec["kind"]
        self.model = model or os.getenv("LLM_MODEL") or spec["model"]
        self.base_url = spec["base_url"]
        self.key_env = spec["key_env"]
        self.console = spec["console"]

        self.api_key = os.getenv(spec["key_env"]) if spec["key_env"] else "not-needed"
        if not self.api_key:
            raise LLMConfigError(
                f"{spec['key_env']} is not set, so provider '{self.provider}' cannot run. "
                f"Add it to your .env file (get a key at {spec['console']}), "
                f"or set LLM_PROVIDER to a provider you do have a key for."
            )

        self._client = self._build_client()

    # ------------------------------------------------------------------

    def _build_client(self):
        if self.kind == "anthropic":
            try:
                import anthropic
            except ImportError as exc:  # pragma: no cover - depends on install
                raise LLMConfigError(
                    "The 'anthropic' package is required for LLM_PROVIDER=anthropic. "
                    "Install it with: pip install anthropic"
                ) from exc
            # max_retries=0: this class owns the retry policy, and letting the
            # SDK retry underneath it would multiply the attempts silently.
            return anthropic.Anthropic(
                api_key=self.api_key,
                timeout=REQUEST_TIMEOUT_SECONDS,
                max_retries=0,
            )

        try:
            from openai import OpenAI
        except ImportError as exc:  # pragma: no cover - depends on install
            raise LLMConfigError(
                f"The 'openai' package is required for LLM_PROVIDER={self.provider} "
                "(these providers use the OpenAI-compatible API shape). "
                "Install it with: pip install openai"
            ) from exc

        kwargs = {
            "api_key": self.api_key,
            "timeout": REQUEST_TIMEOUT_SECONDS,
            "max_retries": 0,   # see the note in _build_client's anthropic branch
        }
        if self.base_url:
            kwargs["base_url"] = self.base_url
        return OpenAI(**kwargs)

    # ------------------------------------------------------------------

    def complete(self, system: str, user: str, max_tokens: int = 1024) -> str:
        """
        Send one system + one user turn and return the response text.

        Deliberately minimal: both callers want a single string back, and
        keeping the surface this small is what lets a stub stand in for it.

        Transient provider failures are retried with exponential backoff.
        Configuration failures are translated into an LLMConfigError that says
        what to change, rather than surfacing a bare status code.
        """
        for attempt in range(1, MAX_ATTEMPTS + 1):
            try:
                return self._request(system, user, max_tokens)
            except Exception as exc:
                status = getattr(exc, "status_code", None)

                if status in CONFIG_STATUS:
                    raise self._explain(status) from exc

                transient = (
                    status in RETRY_STATUS
                    or type(exc).__name__ in RETRY_EXCEPTIONS
                )
                if transient and attempt < MAX_ATTEMPTS:
                    delay = BACKOFF_SECONDS * (2 ** (attempt - 1))
                    reason = status if status is not None else type(exc).__name__
                    print(
                        f"   [{self.describe()}] provider returned {reason}; "
                        f"retrying in {delay:.0f}s "
                        f"(attempt {attempt} of {MAX_ATTEMPTS - 1})"
                    )
                    time.sleep(delay)
                    continue

                raise

        # Unreachable: the final attempt either returns or raises.
        raise LLMConfigError("exhausted retries without a result")

    def _explain(self, status: int) -> LLMConfigError:
        """Turn a bare 401/403/404 into something actionable."""
        if status == 404:
            return LLMConfigError(
                f"{self.provider} has no model called '{self.model}'. "
                "Model names are retired regularly, especially on the free "
                f"providers - check the current list at {self.console} and set "
                "LLM_MODEL in .env (or pass --model) to one that exists."
            )
        return LLMConfigError(
            f"{self.provider} rejected the credentials in {self.key_env} "
            f"({status}). Check the key is current and has access to "
            f"'{self.model}', or generate a new one at {self.console}."
        )

    def _request(self, system: str, user: str, max_tokens: int) -> str:
        if self.kind == "anthropic":
            # No temperature here on purpose: current Claude models reject
            # sampling parameters, and the system prompt already pins the
            # output format.
            response = self._client.messages.create(
                model=self.model,
                max_tokens=max_tokens,
                system=system,
                messages=[{"role": "user", "content": user}],
            )
            return "".join(
                block.text for block in response.content if block.type == "text"
            ).strip()

        response = self._client.chat.completions.create(
            model=self.model,
            max_tokens=max_tokens,
            temperature=0.1,   # low, for consistent structured output
            messages=[
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
        )
        return (response.choices[0].message.content or "").strip()

    def describe(self) -> str:
        """Short label for logs, e.g. 'anthropic/claude-opus-5-5'."""
        return f"{self.provider}/{self.model}"


# ---------------------------------------------------------------------------
# Helpers shared by the callers
# ---------------------------------------------------------------------------

_FENCE = re.compile(r"^\s*```(?:json)?\s*|\s*```\s*$", re.IGNORECASE)


def parse_json_response(raw: str) -> dict:
    """
    Parse a model's JSON reply, tolerating the two things models do anyway:
    wrapping it in a markdown fence, and adding a sentence before or after it.

    Raises ValueError if nothing JSON-shaped can be recovered, so callers can
    record the failure against the finding instead of crashing the pipeline.
    """
    text = _FENCE.sub("", raw.strip())

    try:
        return json.loads(text)
    except json.JSONDecodeError:
        pass

    start, end = text.find("{"), text.rfind("}")
    if start != -1 and end > start:
        try:
            return json.loads(text[start:end + 1])
        except json.JSONDecodeError:
            pass

    raise ValueError(f"No valid JSON object in model response: {raw[:200]}")
