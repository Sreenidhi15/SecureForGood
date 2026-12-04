"""
Phase 2 - the synthetic finding generator.

The point of this module is that anyone can exercise the pipeline without a
domain-joined Windows machine, and get a different plausible organization each
time rather than the one fixed set of mock findings. These tests hold it to
that: valid against the real schema, reproducible under a seed, varied without
one, and never emitting an address that could belong to a real network.
"""

import ipaddress
import json
import re

import pytest

from phase2.finding_generator import (
    FindingGenerator,
    PROFILES,
    DEFAULT_PROFILE,
    DOC_NETS,
)
from phase2.finding_schema import Finding, Severity


# ---------------------------------------------------------------------------
# Profiles
# ---------------------------------------------------------------------------

def test_default_profile_exists():
    assert DEFAULT_PROFILE in PROFILES


def test_every_profile_is_usable():
    for name, spec in PROFILES.items():
        assert spec["blurb"], name
        assert spec["count"] > 0, name
        assert any(w > 0 for w in spec["weights"].values()), name


def test_unknown_profile_is_rejected_by_name():
    with pytest.raises(ValueError) as exc:
        FindingGenerator(profile="enterprise-megacorp")
    assert "enterprise-megacorp" in str(exc.value)
    assert DEFAULT_PROFILE in str(exc.value), "the error should list the real choices"


@pytest.mark.parametrize("profile", sorted(PROFILES))
def test_every_profile_generates_its_advertised_count(profile):
    findings = FindingGenerator(profile=profile, seed=1).generate()
    assert len(findings) == PROFILES[profile]["count"]


# ---------------------------------------------------------------------------
# The findings themselves
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("profile", sorted(PROFILES))
def test_output_validates_against_the_real_finding_schema(profile):
    """Phases 3 to 6 must not be able to tell these from a real scan."""
    for item in FindingGenerator(profile=profile, seed=2).generate_dicts():
        Finding(**item)          # raises if the shape is wrong


def test_findings_are_json_serializable():
    dicts = FindingGenerator(seed=3).generate_dicts()
    assert json.loads(json.dumps(dicts)) == dicts


def test_finding_ids_are_unique():
    findings = FindingGenerator(profile="breached", seed=4).generate()
    ids = [f.finding_id for f in findings]
    assert len(ids) == len(set(ids))


def test_severities_are_real_severities():
    allowed = {s.value for s in Severity}
    for item in FindingGenerator(profile="clinic", seed=5).generate_dicts():
        assert item["severity"] in allowed


def test_descriptions_are_substantial():
    for f in FindingGenerator(profile="legal-aid", seed=6).generate():
        assert len(f.description) > 25


# ---------------------------------------------------------------------------
# Reproducibility - what makes a generated set usable in a bug report
# ---------------------------------------------------------------------------

def test_the_same_seed_gives_the_same_organization():
    a = FindingGenerator(profile="clinic", seed=99).generate_dicts()
    b = FindingGenerator(profile="clinic", seed=99).generate_dicts()
    assert [x["description"] for x in a] == [x["description"] for x in b]


def test_different_seeds_give_different_organizations():
    a = FindingGenerator(profile="clinic", seed=1).generate_dicts()
    b = FindingGenerator(profile="clinic", seed=2).generate_dicts()
    assert [x["description"] for x in a] != [x["description"] for x in b]


def test_count_overrides_the_profile():
    assert len(FindingGenerator(profile="well-run", seed=7, count=15).generate()) == 15


# ---------------------------------------------------------------------------
# Safety - nothing here may look like a real network
# ---------------------------------------------------------------------------

_IP = re.compile(r"\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b")


@pytest.mark.parametrize("profile", sorted(PROFILES))
def test_every_address_is_a_documentation_address(profile):
    """
    RFC 5737 ranges only. Generated findings get committed, pasted into issues
    and sent to third-party models, so none of them may name a routable host.
    """
    for seed in range(8):
        for item in FindingGenerator(profile=profile, seed=seed).generate_dicts():
            blob = item["description"] + json.dumps(item["raw_data"])
            for found in _IP.findall(blob):
                assert any(found.startswith(net) for net in DOC_NETS), (
                    f"{found} is not an RFC 5737 documentation address"
                )
                assert not ipaddress.ip_address(found).is_global, (
                    f"{found} is globally routable"
                )


def test_no_private_range_addresses_either():
    """
    192.168.x looks local and harmless, which is exactly the problem - a reader
    cannot tell it from their own network.
    """
    for seed in range(5):
        for item in FindingGenerator(profile="breached", seed=seed).generate_dicts():
            blob = item["description"] + json.dumps(item["raw_data"])
            assert "192.168." not in blob
            assert "10.0." not in blob


# ---------------------------------------------------------------------------
# Configuration findings an organization can only have one of
# ---------------------------------------------------------------------------

def test_an_organization_has_only_one_password_policy():
    for seed in range(6):
        findings = FindingGenerator(profile="breached", seed=seed, count=20).generate()
        policies = [f for f in findings if f.finding_id.startswith("PWD")]
        assert len(policies) <= 1
