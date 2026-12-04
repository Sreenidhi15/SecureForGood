"""Phase 3 - the control mapper, driven by a stubbed model."""

import json

import pytest

from phase3.control_mapper import (
    ControlMapper,
    MappingCache,
    MIN_CONFIDENCE,
    MAX_CONTROLS_PER_FINDING,
)
from tests.conftest import StubLLM


@pytest.fixture
def mapper(stub_llm, tmp_path):
    cache = MappingCache(db_path=str(tmp_path / "cache.db"))
    return ControlMapper(client=stub_llm, cache=cache)


def _mapper_with(client, tmp_path):
    return ControlMapper(client=client, cache=MappingCache(db_path=str(tmp_path / "c.db")))


# ---------------------------------------------------------------------------
# The prompt the model receives
# ---------------------------------------------------------------------------

def test_the_model_is_actually_called(mapper, stub_llm, sample_findings):
    mapper.map_finding(sample_findings[0])
    assert len(stub_llm.calls) == 1


def test_prompt_carries_the_finding_the_model_must_judge(mapper, stub_llm, sample_findings):
    mapper.map_finding(sample_findings[0])
    prompt = stub_llm.calls[0]["user"]
    assert "EVT-4625-001" in prompt
    assert "svc_backup" in prompt
    assert "HIGH" in prompt


def test_system_prompt_sets_the_compliance_analyst_role(mapper, stub_llm, sample_findings):
    mapper.map_finding(sample_findings[0])
    system = mapper.client.calls[0]["system"]
    assert "NIST SP 800-53" in system


# ---------------------------------------------------------------------------
# What comes back
# ---------------------------------------------------------------------------

def test_result_shape(mapper, sample_findings):
    result = mapper.map_finding(sample_findings[0])
    assert result["finding_id"] == "EVT-4625-001"
    assert result["model"] == StubLLM.model
    for mapping in result["mapped_controls"]:
        assert set(mapping) == {"control_id", "confidence", "rationale"}


def test_finding_id_comes_from_us_not_from_the_model(tmp_path, sample_findings):
    """A model that echoes the wrong id must not corrupt the gap analysis."""
    liar = StubLLM(response=json.dumps({
        "finding_id": "COMPLETELY-WRONG",
        "mapped_controls": [{"control_id": "AC-7", "confidence": 0.9, "rationale": "x"}],
    }))
    result = _mapper_with(liar, tmp_path).map_finding(sample_findings[0])
    assert result["finding_id"] == "EVT-4625-001"


def test_control_ids_are_normalized_to_upper_case(tmp_path, sample_findings):
    lower = StubLLM(response=json.dumps({
        "finding_id": "X",
        "mapped_controls": [{"control_id": " ac-7 ", "confidence": 0.9, "rationale": "x"}],
    }))
    result = _mapper_with(lower, tmp_path).map_finding(sample_findings[0])
    assert result["mapped_controls"][0]["control_id"] == "AC-7"


def test_low_confidence_mappings_are_dropped(tmp_path, sample_findings):
    noisy = StubLLM(response=json.dumps({
        "finding_id": "X",
        "mapped_controls": [
            {"control_id": "AC-7", "confidence": 0.95, "rationale": "strong"},
            {"control_id": "PE-3", "confidence": 0.10, "rationale": "a guess"},
        ],
    }))
    controls = _mapper_with(noisy, tmp_path).map_finding(sample_findings[0])["mapped_controls"]
    assert [m["control_id"] for m in controls] == ["AC-7"]
    assert all(m["confidence"] >= MIN_CONFIDENCE for m in controls)


def test_too_many_mappings_are_capped(tmp_path, sample_findings):
    chatty = StubLLM(response=json.dumps({
        "finding_id": "X",
        "mapped_controls": [
            {"control_id": f"AC-{i}", "confidence": 0.9, "rationale": "x"}
            for i in range(1, 9)
        ],
    }))
    controls = _mapper_with(chatty, tmp_path).map_finding(sample_findings[0])["mapped_controls"]
    assert len(controls) == MAX_CONTROLS_PER_FINDING


def test_duplicate_controls_are_merged_at_the_highest_confidence(tmp_path, sample_findings):
    repeater = StubLLM(response=json.dumps({
        "finding_id": "X",
        "mapped_controls": [
            {"control_id": "AC-7", "confidence": 0.70, "rationale": "first"},
            {"control_id": "AC-7", "confidence": 0.95, "rationale": "again"},
        ],
    }))
    controls = _mapper_with(repeater, tmp_path).map_finding(sample_findings[0])["mapped_controls"]
    assert len(controls) == 1
    assert controls[0]["confidence"] == 0.95


def test_results_are_sorted_by_confidence(mapper, sample_findings):
    for finding in sample_findings:
        scores = [m["confidence"] for m in mapper.map_finding(finding)["mapped_controls"]]
        assert scores == sorted(scores, reverse=True)


def test_confidence_is_clamped_to_one(tmp_path, sample_findings):
    overconfident = StubLLM(response=json.dumps({
        "finding_id": "X",
        "mapped_controls": [{"control_id": "AC-7", "confidence": 7.5, "rationale": "x"}],
    }))
    controls = _mapper_with(overconfident, tmp_path).map_finding(sample_findings[0])["mapped_controls"]
    assert controls[0]["confidence"] == 1.0


def test_non_numeric_confidence_is_treated_as_zero(tmp_path, sample_findings):
    weird = StubLLM(response=json.dumps({
        "finding_id": "X",
        "mapped_controls": [{"control_id": "AC-7", "confidence": "very high", "rationale": "x"}],
    }))
    controls = _mapper_with(weird, tmp_path).map_finding(sample_findings[0])["mapped_controls"]
    assert controls == []


# ---------------------------------------------------------------------------
# Failure handling - one bad response must not sink the audit
# ---------------------------------------------------------------------------

def test_unparseable_response_records_an_error_instead_of_raising(tmp_path, sample_findings):
    refuser = StubLLM(response="I'm sorry, I can't help with security findings.")
    result = _mapper_with(refuser, tmp_path).map_finding(sample_findings[0])
    assert result["mapped_controls"] == []
    assert "error" in result
    assert result["finding_id"] == "EVT-4625-001"


def test_a_bad_response_is_not_cached(tmp_path, sample_findings):
    refuser = StubLLM(response="nope")
    mapper = _mapper_with(refuser, tmp_path)
    mapper.map_finding(sample_findings[0])
    mapper.map_finding(sample_findings[0])
    assert len(refuser.calls) == 2, "a failed mapping should be retried, not cached"


def test_map_all_keeps_going_past_a_failure(tmp_path, sample_findings):
    refuser = StubLLM(response="nope")
    results = _mapper_with(refuser, tmp_path).map_all(sample_findings)
    assert len(results) == len(sample_findings)


# ---------------------------------------------------------------------------
# Cache
# ---------------------------------------------------------------------------

def test_second_call_for_the_same_finding_hits_the_cache(mapper, stub_llm, sample_findings):
    first = mapper.map_finding(sample_findings[0])
    second = mapper.map_finding(sample_findings[0])
    assert first == second
    assert len(stub_llm.calls) == 1, "the second call should not reach the model"


def test_cache_is_keyed_by_model_too(tmp_path, sample_findings):
    cache = MappingCache(db_path=str(tmp_path / "shared.db"))

    first_model = StubLLM()
    ControlMapper(client=first_model, cache=cache).map_finding(sample_findings[0])

    class OtherModel(StubLLM):
        model = "stub-model-2"

    second_model = OtherModel()
    cache2 = MappingCache(db_path=str(tmp_path / "shared.db"))
    ControlMapper(client=second_model, cache=cache2).map_finding(sample_findings[0])

    assert len(second_model.calls) == 1, "a different model must not reuse the first one's answer"


def test_map_all_returns_one_result_per_finding(mapper, sample_findings):
    results = mapper.map_all(sample_findings)
    assert [r["finding_id"] for r in results] == [f["finding_id"] for f in sample_findings]
