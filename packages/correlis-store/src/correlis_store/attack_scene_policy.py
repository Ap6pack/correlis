from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass


class AttackScenePolicyNotFound(LookupError):
    """Raised when an exact scene policy identity is not installed."""


@dataclass(frozen=True, slots=True, init=False)
class AttackScenePolicyDefinition:
    policy_name: str
    policy_version: str
    _manifest_json: str

    def __init__(self, policy_name: str, policy_version: str, manifest: dict[str, object]) -> None:
        if not policy_name.strip() or not policy_version.strip():
            raise ValueError("policy name and version must be nonblank")
        object.__setattr__(self, "policy_name", policy_name)
        object.__setattr__(self, "policy_version", policy_version)
        object.__setattr__(
            self, "_manifest_json", json.dumps(manifest, sort_keys=True, separators=(",", ":"))
        )

    @property
    def manifest(self) -> dict[str, object]:
        return json.loads(self._manifest_json)

    def manifest_sha256(self) -> str:
        return hashlib.sha256(self._manifest_json.encode()).hexdigest()


BUILTIN_ATTACK_SCENE_POLICY_NAME = "correlis-root-chain"
BUILTIN_ATTACK_SCENE_POLICY_VERSION = "1"

BUILTIN_ATTACK_SCENE_POLICY = AttackScenePolicyDefinition(
    BUILTIN_ATTACK_SCENE_POLICY_NAME,
    BUILTIN_ATTACK_SCENE_POLICY_VERSION,
    {
        "anchor": {
            "relationship_type": "exploited",
            "provenance": "deterministic",
            "rule_id": "COR-SEQ-001",
            "rule_version": "1",
            "only_automatic_scene_root": True,
        },
        "scene_identity": {
            "strategy": "root_relationship",
            "format": "scene:<root_relationship_id>",
        },
        "relationship_membership": {
            "recognized": [
                {
                    "rule_id": "COR-SEQ-001",
                    "rule_version": "1",
                    "relationship_type": "exploited",
                    "semantics": "root_and_immutable_derivation_support_context",
                },
                {
                    "rule_id": "COR-SEQ-002",
                    "rule_version": "1",
                    "relationship_type": "compromised",
                    "semantics": (
                        "join_every_root_reachable_through_immutable_derivation_support_lineage"
                    ),
                },
                {
                    "rule_id": "COR-SEQ-003",
                    "rule_version": "1",
                    "relationship_type": "moved_laterally_to",
                    "semantics": (
                        "join_every_root_reachable_through_immutable_derivation_support_lineage"
                    ),
                },
            ],
            "multiple_root_memberships": "permitted",
            "automatic_scene_merge": False,
        },
        "entity_membership": "source_and_target_endpoints_of_member_relationships_only",
        "observation_membership": {
            "source": "relationship_observations_lineage_of_member_relationships_only",
            "ingest_sequence_boundary_required": True,
            "event_time_windows": False,
        },
        "incident_state": {
            "COR-SEQ-001": {"state": "observed", "reason_code": "deterministic_exploit_observed"},
            "COR-SEQ-002": {
                "state": "confirmed",
                "reason_code": "deterministic_compromise_confirmed",
            },
            "COR-SEQ-003": {"state": "confirmed", "transition": False},
            "automatic_potential": False,
            "automatic_states_forbidden": ["contained", "closed"],
        },
    },
)


REVIEW_PRUNING_ATTACK_SCENE_POLICY_VERSION = "2"
DEFAULT_ATTACK_SCENE_POLICY_VERSION = REVIEW_PRUNING_ATTACK_SCENE_POLICY_VERSION
DISPUTED_REVIEW_STATUSES = ("rejected", "suppressed")


def _with_review_pruning(manifest: dict[str, object]) -> dict[str, object]:
    return {
        **manifest,
        "analyst_review": {
            "effect": "prune",
            "disputed_statuses": list(DISPUTED_REVIEW_STATUSES),
            "review_order": "latest_by_event_time_then_observation_id",
            "as_of": "ingest_sequence_boundary",
            "derivation_with_disputed_relationship_or_support": "excluded",
            "root_without_undisputed_derivation": "withdraw_scene_keep_last_membership",
            "membership_shrinks": True,
            "state": {
                "lower_automatic_state": {"reason_code": "analyst_review_disputed"},
                "restore_automatic_state": {"reason_code": "analyst_review_restored"},
                "analyst_states_preserved": ["contained", "closed"],
            },
        },
    }


REVIEW_PRUNING_ATTACK_SCENE_POLICY = AttackScenePolicyDefinition(
    BUILTIN_ATTACK_SCENE_POLICY_NAME,
    REVIEW_PRUNING_ATTACK_SCENE_POLICY_VERSION,
    _with_review_pruning(BUILTIN_ATTACK_SCENE_POLICY.manifest),
)


OUTCOME_AWARE_ATTACK_SCENE_POLICY_VERSION = "3"


def _with_rule_version(manifest: dict[str, object], rule_version: str) -> dict[str, object]:
    membership = manifest["relationship_membership"]
    return {
        **manifest,
        "anchor": {**manifest["anchor"], "rule_version": rule_version},
        "relationship_membership": {
            **membership,
            "recognized": [
                {**rule, "rule_version": rule_version} for rule in membership["recognized"]
            ],
        },
    }


# Policy v2 for the outcome-aware rules (version "2") of correlis-sequence/4.
OUTCOME_AWARE_ATTACK_SCENE_POLICY = AttackScenePolicyDefinition(
    BUILTIN_ATTACK_SCENE_POLICY_NAME,
    OUTCOME_AWARE_ATTACK_SCENE_POLICY_VERSION,
    _with_rule_version(REVIEW_PRUNING_ATTACK_SCENE_POLICY.manifest, "2"),
)


def policy_root_rule(manifest: dict[str, object]) -> tuple[str, str, str]:
    """The (rule id, rule version, relationship type) that starts a scene."""

    anchor = manifest["anchor"]
    return anchor["rule_id"], anchor["rule_version"], anchor["relationship_type"]


def policy_joining_rules(manifest: dict[str, object]) -> frozenset[tuple[str, str, str]]:
    """The rules whose relationships may join a scene through derivation lineage."""

    recognized = {
        (rule["rule_id"], rule["rule_version"], rule["relationship_type"])
        for rule in manifest["relationship_membership"]["recognized"]
    }
    return frozenset(recognized - {policy_root_rule(manifest)})


def policy_recognizes_ruleset(
    manifest: dict[str, object], rule_manifest: dict[str, object]
) -> bool:
    """Whether every rule in a correlation ruleset can take part in the policy's scenes."""

    recognized = {policy_root_rule(manifest), *policy_joining_rules(manifest)}
    return all(
        (rule["rule_id"], rule["rule_version"], rule["output_relationship_type"]) in recognized
        for rule in rule_manifest["rules"]
    )


def policy_prunes_disputed(manifest: dict[str, object]) -> bool:
    review = manifest.get("analyst_review")
    return isinstance(review, dict) and review.get("effect") == "prune"


class AttackScenePolicyCatalog:
    def __init__(self, policies: tuple[AttackScenePolicyDefinition, ...]) -> None:
        values: dict[tuple[str, str], AttackScenePolicyDefinition] = {}
        for policy in policies:
            key = (policy.policy_name, policy.policy_version)
            if key in values:
                raise ValueError(f"duplicate attack scene policy: {key[0]}/{key[1]}")
            values[key] = policy
        self._policies = tuple(values[key] for key in sorted(values))

    def get(self, policy_name: str, policy_version: str) -> AttackScenePolicyDefinition | None:
        return next(
            (
                p
                for p in self._policies
                if (p.policy_name, p.policy_version) == (policy_name, policy_version)
            ),
            None,
        )

    def require(self, policy_name: str, policy_version: str) -> AttackScenePolicyDefinition:
        policy = self.get(policy_name, policy_version)
        if policy is None:
            raise AttackScenePolicyNotFound(
                f"attack scene policy not found: {policy_name}/{policy_version}"
            )
        return policy

    def list(self) -> tuple[AttackScenePolicyDefinition, ...]:
        return self._policies


BUILTIN_ATTACK_SCENE_POLICY_CATALOG = AttackScenePolicyCatalog(
    (
        BUILTIN_ATTACK_SCENE_POLICY,
        REVIEW_PRUNING_ATTACK_SCENE_POLICY,
        OUTCOME_AWARE_ATTACK_SCENE_POLICY,
    )
)


def resolve_attack_scene_policy(
    policy_name: str, policy_version: str
) -> AttackScenePolicyDefinition:
    return BUILTIN_ATTACK_SCENE_POLICY_CATALOG.require(policy_name, policy_version)


def default_attack_scene_policy_version(rule_manifest: dict[str, object]) -> str:
    """The policy version to use with a correlation ruleset when none is requested."""

    if policy_recognizes_ruleset(OUTCOME_AWARE_ATTACK_SCENE_POLICY.manifest, rule_manifest):
        return OUTCOME_AWARE_ATTACK_SCENE_POLICY_VERSION
    return DEFAULT_ATTACK_SCENE_POLICY_VERSION
