from __future__ import annotations

import json

import pytest
from correlis_store import (
    BUILTIN_ATTACK_SCENE_POLICY,
    BUILTIN_ATTACK_SCENE_POLICY_CATALOG,
    DEFAULT_ATTACK_SCENE_POLICY_VERSION,
    OUTCOME_AWARE_ATTACK_SCENE_POLICY,
    REVIEW_PRUNING_ATTACK_SCENE_POLICY,
    AttackScenePolicyCatalog,
    AttackScenePolicyDefinition,
    AttackScenePolicyNotFound,
    attack_scene_id,
    policy_prunes_disputed,
    resolve_attack_scene_policy,
)


def test_builtin_attack_scene_policy_is_exact_and_deterministic():
    assert BUILTIN_ATTACK_SCENE_POLICY_CATALOG.list() == (
        BUILTIN_ATTACK_SCENE_POLICY,
        REVIEW_PRUNING_ATTACK_SCENE_POLICY,
        OUTCOME_AWARE_ATTACK_SCENE_POLICY,
    )
    # Stored configurations are verified against these hashes; they must never change.
    assert BUILTIN_ATTACK_SCENE_POLICY.manifest_sha256() == (
        "cf1828c6330b1cd3f287d28d71e0eca9c3d57be0d0a28a86b58145482aa0fc85"
    )
    assert REVIEW_PRUNING_ATTACK_SCENE_POLICY.manifest_sha256() == (
        "43524084395350798c0ed56f9c77aa4426f2f86cdfb41b142e730095c48c6431"
    )
    assert OUTCOME_AWARE_ATTACK_SCENE_POLICY.manifest_sha256() == (
        "60028fe319c0f6199e3d3d4f9693b65b0a1b34c885680db82f18979d856a39e0"
    )
    v2 = REVIEW_PRUNING_ATTACK_SCENE_POLICY.manifest
    assert {k: v for k, v in v2.items() if k != "analyst_review"} == (
        BUILTIN_ATTACK_SCENE_POLICY.manifest
    )
    assert policy_prunes_disputed(v2)
    assert not policy_prunes_disputed(BUILTIN_ATTACK_SCENE_POLICY.manifest)
    v3 = OUTCOME_AWARE_ATTACK_SCENE_POLICY.manifest
    assert json.dumps(v3).replace('"rule_version": "2"', '"rule_version": "1"') == json.dumps(v2)
    assert DEFAULT_ATTACK_SCENE_POLICY_VERSION == "2"
    assert resolve_attack_scene_policy("correlis-root-chain", "1") is BUILTIN_ATTACK_SCENE_POLICY
    assert len(BUILTIN_ATTACK_SCENE_POLICY.manifest_sha256()) == 64
    assert (
        BUILTIN_ATTACK_SCENE_POLICY.manifest_sha256()
        == BUILTIN_ATTACK_SCENE_POLICY.manifest_sha256()
    )
    assert BUILTIN_ATTACK_SCENE_POLICY.manifest["anchor"] == {
        "relationship_type": "exploited",
        "provenance": "deterministic",
        "rule_id": "COR-SEQ-001",
        "rule_version": "1",
        "only_automatic_scene_root": True,
    }


@pytest.mark.parametrize("name, version", [("unknown", "1"), ("correlis-root-chain", "99")])
def test_policy_resolution_has_no_fallback(name, version):
    with pytest.raises(AttackScenePolicyNotFound):
        resolve_attack_scene_policy(name, version)


def test_catalog_rejects_duplicate_identity():
    policy = AttackScenePolicyDefinition("p", "1", {})
    with pytest.raises(ValueError):
        AttackScenePolicyCatalog((policy, policy))


def test_attack_scene_id_is_root_derived_and_validated():
    assert attack_scene_id("a" * 32) == "scene:" + "a" * 32
    with pytest.raises(ValueError):
        attack_scene_id("  ")
