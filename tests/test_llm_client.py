"""Phase 3 - the provider adapter and its JSON parsing."""

import pytest

from phase3.llm_client import (
    LLMClient,
    LLMConfigError,
    PROVIDERS,
    DEFAULT_PROVIDER,
    parse_json_response,
)


# ---------------------------------------------------------------------------
# Provider table
# ---------------------------------------------------------------------------

def test_default_provider_is_in_the_table():
    assert DEFAULT_PROVIDER in PROVIDERS


def test_every_provider_entry_is_complete():
    for name, spec in PROVIDERS.items():
        assert spec["kind"] in ("anthropic", "openai"), name
        assert spec["model"], name
        assert spec["console"].startswith("https://"), name
        # Only the local provider may omit a key env var.
        if not spec["key_env"]:
            assert name == "ollama"


def test_only_local_provider_needs_no_key():
    keyless = [name for name, spec in PROVIDERS.items() if not spec["key_env"]]
    assert keyless == ["ollama"]


def test_openai_compatible_providers_have_a_base_url():
    for name, spec in PROVIDERS.items():
        if spec["kind"] == "openai" and name != "openai":
            assert spec["base_url"].startswith("http"), name


# ---------------------------------------------------------------------------
# Configuration errors
# ---------------------------------------------------------------------------

def test_unknown_provider_is_rejected(monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", "definitely-not-a-provider")
    with pytest.raises(LLMConfigError) as exc:
        LLMClient()
    assert "definitely-not-a-provider" in str(exc.value)


def test_missing_key_names_the_variable_and_where_to_get_one(monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.setenv("LLM_PROVIDER", "anthropic")
    with pytest.raises(LLMConfigError) as exc:
        LLMClient()
    message = str(exc.value)
    assert "ANTHROPIC_API_KEY" in message
    assert "platform.claude.com" in message


def test_provider_argument_overrides_the_environment(monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", "anthropic")
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    with pytest.raises(LLMConfigError) as exc:
        LLMClient(provider="groq")
    assert "GROQ_API_KEY" in str(exc.value)


def test_model_can_be_overridden_without_touching_the_provider(monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", "ollama")      # keyless, so it constructs
    monkeypatch.setenv("LLM_MODEL", "qwen2.5:7b")
    pytest.importorskip("openai", reason="openai package needed for the compatible path")
    client = LLMClient()
    assert client.model == "qwen2.5:7b"
    assert client.describe() == "ollama/qwen2.5:7b"


# ---------------------------------------------------------------------------
# JSON parsing - what models actually return
# ---------------------------------------------------------------------------

def test_parses_plain_json():
    assert parse_json_response('{"a": 1}') == {"a": 1}


def test_parses_json_in_a_markdown_fence():
    assert parse_json_response('```json\n{"a": 1}\n```') == {"a": 1}


def test_parses_json_in_a_bare_fence():
    assert parse_json_response('```\n{"a": 1}\n```') == {"a": 1}


def test_parses_json_with_chatter_around_it():
    raw = 'Sure! Here is the mapping you asked for:\n{"a": 1}\nLet me know if you need more.'
    assert parse_json_response(raw) == {"a": 1}


def test_parses_nested_objects():
    raw = '{"finding_id": "X", "mapped_controls": [{"control_id": "AC-7"}]}'
    assert parse_json_response(raw)["mapped_controls"][0]["control_id"] == "AC-7"


def test_unparseable_response_raises_value_error():
    with pytest.raises(ValueError):
        parse_json_response("I am afraid I cannot help with that request.")


def test_empty_response_raises_value_error():
    with pytest.raises(ValueError):
        parse_json_response("")
