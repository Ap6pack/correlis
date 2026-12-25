"""Outcomes: attempts, blocks, and failures never count as exploitation or movement."""

from __future__ import annotations

from pathlib import Path

import pytest
from correlis_api.scenarios import ScenarioRepository
from correlis_schema import Observation, ObservationOutcome, RelationshipType
from correlis_store import (
    AttackSceneProjectionRepository,
    AttackSceneRepository,
    ObservationRepository,
    ProjectorStateConflict,
    RelationshipRepository,
    apply_ingest_defaults,
    canonical_model_sha256,
    create_session_factory,
)
from correlis_store.models import Base
from pydantic import ValidationError
from sqlalchemy import create_engine

from services.api.src.correlis_api import admin

SCENARIOS = Path(__file__).parents[1] / "scenarios"
TRIGGERS = ("obs-003-exploit", "obs-004-process", "obs-006-auth")
EXPLOIT, PROCESS, AUTH = TRIGGERS
ALL_SUCCEEDED = dict.fromkeys(TRIGGERS, ObservationOutcome.SUCCEEDED)
NOT_SUCCEEDED = (
    None,
    ObservationOutcome.ATTEMPTED,
    ObservationOutcome.BLOCKED,
    ObservationOutcome.UNKNOWN,
)
DERIVED = {"exploited", "compromised", "moved_laterally_to"}

MINIMAL = {
    "tenant_id": "demo",
    "source": "my-ids",
    "event_time": "2026-07-18T15:00:00Z",
    "sensor_id": "my-ids:edge-1",
    "event_class": "network_activity",
    "activity": "exploit_attempt",
    "severity": "high",
    "confidence": 0.9,
    "subject": {"id": "ip:192.0.2.10", "type": "ip_address", "label": "192.0.2.10"},
    "object": {"id": "asset:web-01", "type": "asset", "label": "Public Web Server"},
    "relationship": "targeted",
    "evidence": [
        {
            "type": "raw_event",
            "source": "my-ids",
            "locator": "my-ids://alerts/0001",
            "sha256": "9f2b8c1e3d4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c",
        }
    ],
}


def _parse(**changes) -> Observation:
    return Observation.model_validate({**MINIMAL, **changes})


# --- Contract ---------------------------------------------------------------------------


def test_observation_without_outcome_keeps_its_hash_and_derived_id():
    """Values computed before the field existed; stored observations depend on them."""

    pinned = _parse(
        id="my-ids-0001",
        ingest_time="2026-07-18T15:00:01Z",
        evidence=[{**MINIMAL["evidence"][0], "id": "ev-1", "collected_at": "2026-07-18T15:00:01Z"}],
    )
    assert canonical_model_sha256(pinned) == (
        "5ac0458ac977602f21536b5f89c476aed003648dbf88332ba16e1b2a744ed81a"
    )
    assert "outcome" not in pinned.model_dump(mode="json")
    for body in (_parse(), _parse(outcome=None)):
        derived, _ = apply_ingest_defaults(body)
        assert derived.id == "obs-332ef3bb50cc33232694c32ba10f328a"


@pytest.mark.parametrize("outcome", list(ObservationOutcome))
def test_outcome_round_trips_and_changes_the_derived_id(outcome):
    observation = _parse(outcome=outcome.value)
    payload = observation.model_dump(mode="json")
    assert payload["outcome"] == outcome.value
    assert Observation.model_validate(payload).outcome is outcome
    assert apply_ingest_defaults(observation)[0].id != apply_ingest_defaults(_parse())[0].id


def test_unrecognized_outcome_is_rejected():
    with pytest.raises(ValidationError):
        _parse(outcome="success")


@pytest.mark.parametrize("relationship", sorted(DERIVED))
@pytest.mark.parametrize("outcome", ["attempted", "blocked", "unknown"])
def test_success_relationship_cannot_contradict_the_outcome(relationship, outcome):
    with pytest.raises(ValidationError, match="contradicts"):
        _parse(relationship=relationship, outcome=outcome)
    assert _parse(relationship=relationship, outcome="succeeded").relationship == relationship
    assert _parse(relationship=relationship).outcome is None  # accepted before, still accepted


# --- Rules and scenes -------------------------------------------------------------------


class _Handle:
    def dispose(self):
        pass


def _cli(*args: str) -> None:
    assert admin.main(list(args)) == 0


@pytest.fixture
def sf(tmp_path, monkeypatch):
    engine = create_engine(f"sqlite:///{tmp_path / 'outcomes.sqlite'}", future=True)
    Base.metadata.create_all(engine)
    factory = create_session_factory(engine)
    monkeypatch.setattr(admin, "_session_resources", lambda: (_Handle(), factory))
    yield factory
    engine.dispose()


def _ingest(sf, outcomes, *, suffix="", only=None):
    for observation in ScenarioRepository(SCENARIOS).load("initial-access-demo"):
        if only is None or observation.id in only:
            ObservationRepository(sf).put(
                observation.model_copy(
                    update={
                        "id": observation.id + suffix,
                        "outcome": outcomes.get(observation.id),
                    }
                )
            )


def _register_graph(ruleset: str, version: str) -> None:
    _cli("entity-projection", "register", "--version", version)
    _cli("relationship-projection", "register", "--version", version)
    _cli(
        *("correlation-projection", "register", "--version", version),
        *("--relationship-projection-version", version, "--ruleset-version", ruleset),
    )


def _register(ruleset: str, version: str) -> None:
    _register_graph(ruleset, version)
    _cli(
        *("attack-scene-projection", "register", "--version", version),
        *("--entity-projection-version", version),
        *("--relationship-projection-version", version),
        *("--correlation-projection-version", version),
    )


def _run(version: str) -> None:
    for name in ("entity", "relationship", "correlation", "attack-scene"):
        _cli(f"{name}-projection", "run", "--version", version, "--limit", "500")


def _result(sf, version: str):
    rows = RelationshipRepository(sf).list_relationships(version, "demo", limit=100).items
    derived = {
        str(row.relationship_type): row.rule_version
        for row in rows
        if str(row.provenance) == "deterministic"
    }
    scenes = AttackSceneRepository(sf).list_scenes(projection_version=version, tenant_id="demo")
    return derived, [str(scene.state) for scene in scenes]


def test_succeeded_outcomes_build_the_full_scene_with_version_two_rules(sf):
    _ingest(sf, ALL_SUCCEEDED)
    _register("4", "1")
    config = AttackSceneProjectionRepository(sf).get_projection_config("1")
    assert config.policy_version == "3"  # chosen for the ruleset, not the global default
    _run("1")
    assert _result(sf, "1") == (dict.fromkeys(DERIVED, "2"), ["confirmed"])


@pytest.mark.parametrize("outcome", NOT_SUCCEEDED)
def test_exploit_that_did_not_succeed_derives_nothing(sf, outcome):
    _ingest(sf, {**ALL_SUCCEEDED, EXPLOIT: outcome})
    _register("4", "1")
    _run("1")
    assert _result(sf, "1") == ({}, [])


@pytest.mark.parametrize("outcome", NOT_SUCCEEDED)
def test_process_that_did_not_succeed_is_not_a_compromise(sf, outcome):
    _ingest(sf, {**ALL_SUCCEEDED, PROCESS: outcome})
    _register("4", "1")
    _run("1")
    assert _result(sf, "1") == ({"exploited": "2"}, ["observed"])


@pytest.mark.parametrize("outcome", NOT_SUCCEEDED)
def test_authentication_that_did_not_succeed_is_not_lateral_movement(sf, outcome):
    _ingest(sf, {**ALL_SUCCEEDED, AUTH: outcome})
    _register("4", "1")
    _run("1")
    assert _result(sf, "1") == ({"exploited": "2", "compromised": "2"}, ["confirmed"])


def test_failed_logins_then_a_successful_one_is_lateral_movement(sf):
    _ingest(sf, {**ALL_SUCCEEDED, AUTH: ObservationOutcome.BLOCKED})
    _ingest(sf, ALL_SUCCEEDED, suffix="-retry", only={AUTH})
    _register("4", "1")
    _run("1")
    assert _result(sf, "1") == (dict.fromkeys(DERIVED, "2"), ["confirmed"])
    rows = RelationshipRepository(sf).list_relationships("1", "demo", limit=100).items
    (moved,) = (r for r in rows if r.relationship_type == RelationshipType.MOVED_LATERALLY_TO.value)
    lineage = RelationshipRepository(sf).get_lineage("1", "demo", moved.relationship_id)
    assert [o.observation_id for o in lineage.observations] == [f"{AUTH}-retry"]


def test_ruleset_three_ignores_outcomes_and_runs_beside_ruleset_four(sf):
    _ingest(sf, dict.fromkeys(TRIGGERS, ObservationOutcome.BLOCKED))
    _register("3", "1")
    _register("4", "2")
    _run("1")
    _run("2")
    assert _result(sf, "1") == (dict.fromkeys(DERIVED, "1"), ["confirmed"])
    assert _result(sf, "2") == ({}, [])


@pytest.mark.parametrize("ruleset, policy", [("4", "1"), ("4", "2"), ("3", "3"), ("1", "3")])
def test_policy_that_cannot_recognize_the_ruleset_is_refused(sf, ruleset, policy):
    """Such a pair would register and then silently never produce a scene."""

    _register_graph(ruleset, "1")
    with pytest.raises(ProjectorStateConflict, match="does not recognize"):
        AttackSceneProjectionRepository(sf).register_projection(
            projection_version="1",
            entity_projection_version="1",
            relationship_projection_version="1",
            correlation_projection_version="1",
            policy_version=policy,
        )
    assert AttackSceneProjectionRepository(sf).get_projection_config("1") is None


@pytest.mark.parametrize("ruleset, policy", [("1", "2"), ("2", "2"), ("3", "2"), ("4", "3")])
def test_default_policy_follows_the_ruleset(sf, ruleset, policy):
    _register(ruleset, "1")
    again = AttackSceneProjectionRepository(sf).register_projection(
        projection_version="1",
        entity_projection_version="1",
        relationship_projection_version="1",
        correlation_projection_version="1",
    )
    assert again.policy_version == policy
