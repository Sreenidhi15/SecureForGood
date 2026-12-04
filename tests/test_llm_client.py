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


# ---------------------------------------------------------------------------
# Retry and error translation
#
# Free tiers rate-limit and shed load routinely, so a transient refusal must
# not cost the whole audit - while a wrong model or a dead key must fail at
# once, with a message that says what to change.
# ---------------------------------------------------------------------------

class _Boom(Exception):
    def __init__(self, status):
        super().__init__(f"error code: {status}")
        self.status_code = status


@pytest.fixture
def local_client(monkeypatch):
    """A constructible client: ollama needs no key, so nothing is sent anywhere."""
    pytest.importorskip("openai")
    monkeypatch.setenv("LLM_PROVIDER", "ollama")
    monkeypatch.delenv("LLM_MODEL", raising=False)
    return LLMClient()


@pytest.fixture(autouse=True)
def _no_real_sleeping(monkeypatch):
    monkeypatch.setattr("phase3.llm_client.time.sleep", lambda _s: None)


def test_a_transient_failure_is_retried_and_can_succeed(local_client, monkeypatch):
    attempts = []

    def flaky(system, user, max_tokens):
        attempts.append(1)
        if len(attempts) < 3:
            raise _Boom(503)
        return "recovered"

    monkeypatch.setattr(local_client, "_request", flaky)
    assert local_client.complete("s", "u") == "recovered"
    assert len(attempts) == 3


def test_retries_are_bounded(local_client, monkeypatch):
    from phase3.llm_client import MAX_ATTEMPTS

    attempts = []

    def always_busy(system, user, max_tokens):
        attempts.append(1)
        raise _Boom(429)

    monkeypatch.setattr(local_client, "_request", always_busy)
    with pytest.raises(_Boom):
        local_client.complete("s", "u")
    assert len(attempts) == MAX_ATTEMPTS


def test_backoff_grows_between_attempts(local_client, monkeypatch):
    from phase3.llm_client import BACKOFF_SECONDS

    delays = []
    monkeypatch.setattr("phase3.llm_client.time.sleep", delays.append)
    monkeypatch.setattr(local_client, "_request",
                        lambda system, user, max_tokens: (_ for _ in ()).throw(_Boom(503)))
    with pytest.raises(_Boom):
        local_client.complete("s", "u")
    assert delays == sorted(delays)
    assert delays[0] == BACKOFF_SECONDS
    assert delays[-1] > delays[0]


def test_a_bad_request_is_not_retried(local_client, monkeypatch):
    attempts = []

    def bad_request(system, user, max_tokens):
        attempts.append(1)
        raise _Boom(400)

    monkeypatch.setattr(local_client, "_request", bad_request)
    with pytest.raises(_Boom):
        local_client.complete("s", "u")
    assert len(attempts) == 1, "a 400 fails the same way every time; do not retry it"


def test_a_retired_model_says_which_model_and_where_to_look(local_client, monkeypatch):
    monkeypatch.setattr(local_client, "_request",
                        lambda system, user, max_tokens: (_ for _ in ()).throw(_Boom(404)))
    with pytest.raises(LLMConfigError) as exc:
        local_client.complete("s", "u")
    message = str(exc.value)
    assert local_client.model in message
    assert "LLM_MODEL" in message


def test_a_rejected_key_names_the_variable_to_fix(local_client, monkeypatch):
    monkeypatch.setattr(local_client, "_request",
                        lambda system, user, max_tokens: (_ for _ in ()).throw(_Boom(401)))
    with pytest.raises(LLMConfigError) as exc:
        local_client.complete("s", "u")
    assert local_client.key_env in str(exc.value) or "credentials" in str(exc.value)


def test_every_provider_exposes_its_console_and_key_variable(monkeypatch):
    """_explain() reads both off the instance, so they must always be set."""
    pytest.importorskip("openai")
    monkeypatch.setenv("LLM_PROVIDER", "ollama")
    client = LLMClient()
    assert client.console.startswith("https://") or client.provider == "ollama"
    assert hasattr(client, "key_env")


def test_a_timeout_is_retried_even_though_it_has_no_status_code(local_client, monkeypatch):
    """The most ordinary transient failure of all carries no status at all."""
    class APITimeoutError(Exception):
        pass

    attempts = []

    def times_out(system, user, max_tokens):
        attempts.append(1)
        if len(attempts) < 2:
            raise APITimeoutError("Request timed out.")
        return "recovered"

    monkeypatch.setattr(local_client, "_request", times_out)
    assert local_client.complete("s", "u") == "recovered"
    assert len(attempts) == 2


def test_an_unknown_error_without_a_status_is_not_retried(local_client, monkeypatch):
    attempts = []

    def broken(system, user, max_tokens):
        attempts.append(1)
        raise ValueError("something in our own code is wrong")

    monkeypatch.setattr(local_client, "_request", broken)
    with pytest.raises(ValueError):
        local_client.complete("s", "u")
    assert len(attempts) == 1, "a bug in our code must surface, not be retried four times"


def test_the_sdk_is_not_left_retrying_underneath_us(local_client):
    """Double retry would turn 4 attempts into 16 and hide the real latency."""
    assert local_client._client.max_retries == 0


def test_requests_have_a_bounded_timeout(local_client):
    from phase3.llm_client import REQUEST_TIMEOUT_SECONDS
    assert local_client._client.timeout == REQUEST_TIMEOUT_SECONDS
