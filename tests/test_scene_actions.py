from __future__ import annotations

import hashlib
from pathlib import Path

import pytest
from correlis_api.scenarios import ScenarioRepository
from correlis_ontology import ANALYST_ACTION_SOURCE, CORE_ONTOLOGY
from correlis_schema import EventClass, IncidentState, OperationalActionType
from correlis_store import (
    AttackSceneActionRecorder,
    AttackSceneRepository,
    CollectorRepository,
    ObservationRepository,
    OperatorRole,
    OperatorTenantContext,
    SceneActionError,
    SceneActionEvidenceNotFound,
    SceneActionNotAllowed,
    SceneActionNotApplicable,
    SceneNotFound,
    create_session_factory,
    scene_action_from_observation,
    scene_state_after,
)
from correlis_store.models import Base
from sqlalchemy import create_engine

from services.api.src.correlis_api import admin

SCENARIOS = Path(__file__).parents[1] / "scenarios"
CTX = OperatorTenantContext("op-1", "cred-1", "demo", OperatorRole.ANALYST)


class _Handle:
    def __init__(self, engine):
        self.engine = engine

    def dispose(self):
        pass


def _cli(*args: str) -> dict:
    assert admin.main(list(args)) == 0
    return {}


def _run_scene_projector(version: str = "1") -> None:
    _cli("attack-scene-projection", "run", "--version", version, "--limit", "100")


@pytest.fixture
def pipeline(tmp_path, monkeypatch, capsys):
    engine = create_engine(f"sqlite:///{tmp_path / 'actions.sqlite'}", future=True)
    Base.metadata.create_all(engine)
    sf = create_session_factory(engine)
    monkeypatch.setattr(admin, "_session_resources", lambda: (_Handle(engine), sf))
    observations = ObservationRepository(sf)
    for observation in ScenarioRepository(SCENARIOS).load("initial-access-demo"):
        observations.put(observation)
    _cli("entity-projection", "register", "--version", "1")
    _cli("relationship-projection", "register", "--version", "1")
    _cli(
        "correlation-projection",
        "register",
        "--version",
        "1",
        "--relationship-projection-version",
        "1",
        "--ruleset-name",
        "correlis-sequence",
        "--ruleset-version",
        "3",
    )
    _cli(
        "attack-scene-projection",
        "register",
        "--version",
        "1",
        "--entity-projection-version",
        "1",
        "--relationship-projection-version",
        "1",
        "--correlation-projection-version",
        "1",
    )
    _run_all()
    capsys.readouterr()
    (scene,) = AttackSceneRepository(sf).list_scenes(projection_version="1", tenant_id="demo")
    assert scene.state == IncidentState.CONFIRMED
    return sf, scene.scene_id


def _run_all() -> None:
    for projector in (
        "entity-projection",
        "relationship-projection",
        "correlation-projection",
        "attack-scene-projection",
    ):
        _cli(projector, "run", "--version", "1", "--limit", "100")


def _record(sf, scene_id, action_type, reason="Reviewed by IR lead", **kwargs):
    return AttackSceneActionRecorder(sf).record(
        CTX,
        operator_display_name="Ada Analyst",
        projection_version="1",
        scene_id=scene_id,
        action_type=action_type,
        reason=reason,
        **kwargs,
    )


def _scene(sf, scene_id, version="1"):
    return AttackSceneRepository(sf).get_scene(
        projection_version=version, tenant_id="demo", scene_id=scene_id
    )


def _transitions(sf, scene_id, version="1"):
    lineage = AttackSceneRepository(sf).get_lineage(
        projection_version=version, tenant_id="demo", scene_id=scene_id
    )
    return [(t.from_state, t.to_state, t.reason_code) for t in lineage.state_transitions]


def test_contain_then_close_applies_on_projection(pipeline, capsys):
    sf, scene_id = pipeline
    recorded = _record(sf, scene_id, OperationalActionType.MARK_CONTAINED)
    assert recorded.scene_state == IncidentState.CONFIRMED
    assert recorded.pending_state == IncidentState.CONTAINED

    stored = ObservationRepository(sf).get("demo", recorded.observation.id)
    assert stored is not None
    assert stored.event_class == EventClass.ANALYST_ACTION
    assert stored.source == ANALYST_ACTION_SOURCE
    assert stored.subject.id == "identity:operator:op-1"
    assert stored.attributes["target"] == {"type": "attack_scene", "id": scene_id}
    assert stored.attributes["action_attributes"]["projection_version"] == "1"
    assert stored.attributes["action_attributes"]["operator_credential_id"] == "cred-1"
    note = stored.evidence[0]
    assert note.type == "analyst_note"
    assert note.sha256 == hashlib.sha256(b"Reviewed by IR lead").hexdigest()

    assert _scene(sf, scene_id).state == IncidentState.CONFIRMED, "applied only by the projector"
    _run_all()
    capsys.readouterr()
    assert _scene(sf, scene_id).state == IncidentState.CONTAINED

    closed = _record(sf, scene_id, OperationalActionType.CLOSE_SCENE, reason="Rebuilt host")
    assert closed.pending_state == IncidentState.CLOSED
    _run_all()
    assert _scene(sf, scene_id).state == IncidentState.CLOSED
    assert _transitions(sf, scene_id)[-2:] == [
        (IncidentState.CONFIRMED, IncidentState.CONTAINED, "analyst_marked_contained"),
        (IncidentState.CONTAINED, IncidentState.CLOSED, "analyst_closed"),
    ]
    with pytest.raises(SceneActionNotApplicable) as exc:
        _record(sf, scene_id, OperationalActionType.MARK_CONTAINED)
    assert exc.value.current_state == IncidentState.CLOSED


def test_projector_rechecks_actions_recorded_before_it_ran(pipeline, capsys):
    sf, scene_id = pipeline
    first = _record(sf, scene_id, OperationalActionType.CLOSE_SCENE)
    second = _record(sf, scene_id, OperationalActionType.MARK_CONTAINED)
    assert first.pending_state == IncidentState.CLOSED
    assert second.pending_state == IncidentState.CONTAINED
    _run_all()
    capsys.readouterr()
    assert _scene(sf, scene_id).state == IncidentState.CLOSED
    assert _transitions(sf, scene_id)[-1] == (
        IncidentState.CONFIRMED,
        IncidentState.CLOSED,
        "analyst_closed",
    )
    assert ObservationRepository(sf).get("demo", second.observation.id) is not None


def test_record_only_actions_do_not_change_state(pipeline, capsys):
    sf, scene_id = pipeline
    recorded = _record(
        sf,
        scene_id,
        OperationalActionType.ASSIGN_OWNER,
        details={"owner": "ir-team"},
    )
    assert recorded.pending_state is None
    _run_all()
    capsys.readouterr()
    assert _scene(sf, scene_id).state == IncidentState.CONFIRMED
    stored = ObservationRepository(sf).get("demo", recorded.observation.id)
    assert stored.attributes["action_attributes"]["details"] == {"owner": "ir-team"}


def test_scene_state_is_rebuilt_from_actions_in_a_new_projection_version(pipeline, capsys):
    sf, scene_id = pipeline
    _record(sf, scene_id, OperationalActionType.MARK_CONTAINED)
    _run_all()
    _cli(
        "attack-scene-projection",
        "register",
        "--version",
        "2",
        "--entity-projection-version",
        "1",
        "--relationship-projection-version",
        "1",
        "--correlation-projection-version",
        "1",
    )
    _run_scene_projector("2")
    capsys.readouterr()
    assert _scene(sf, scene_id, "2").state == IncidentState.CONTAINED
    assert _transitions(sf, scene_id, "2") == _transitions(sf, scene_id, "1")


def test_validation_errors(pipeline):
    sf, scene_id = pipeline
    with pytest.raises(SceneNotFound):
        _record(sf, "scene:missing", OperationalActionType.MARK_CONTAINED)
    with pytest.raises(SceneNotFound):
        AttackSceneActionRecorder(sf).record(
            OperatorTenantContext("op-1", "cred-1", "other", OperatorRole.ANALYST),
            operator_display_name="Ada",
            projection_version="1",
            scene_id=scene_id,
            action_type=OperationalActionType.MARK_CONTAINED,
            reason="x",
        )
    with pytest.raises(SceneActionNotAllowed):
        _record(sf, scene_id, OperationalActionType.RERUN_RULE)
    with pytest.raises(SceneActionNotAllowed):
        _record(sf, scene_id, "not_an_action")
    with pytest.raises(SceneActionError):
        _record(sf, scene_id, OperationalActionType.MARK_CONTAINED, reason="   ")
    with pytest.raises(SceneActionError):
        _record(
            sf,
            scene_id,
            OperationalActionType.ASSIGN_OWNER,
            details={f"k{i}": "v" for i in range(21)},
        )
    with pytest.raises(SceneActionEvidenceNotFound):
        _record(sf, scene_id, OperationalActionType.MARK_CONTAINED, evidence_ids=["nope"])


def test_existing_tenant_evidence_can_be_referenced(pipeline):
    sf, scene_id = pipeline
    source_obs = ObservationRepository(sf).get("demo", "obs-003-exploit")
    evidence_id = source_obs.evidence[0].id
    recorded = _record(
        sf,
        scene_id,
        OperationalActionType.RECORD_CONTAINMENT_DECISION,
        evidence_ids=[evidence_id, evidence_id],
    )
    assert [e.id for e in recorded.action.evidence][1:] == [evidence_id]
    CORE_ONTOLOGY.validate_action(recorded.action)


def test_only_correlis_recorded_actions_are_applied(pipeline):
    sf, scene_id = pipeline
    recorded = _record(sf, scene_id, OperationalActionType.MARK_CONTAINED)
    assert scene_action_from_observation(recorded.observation) == (
        OperationalActionType.MARK_CONTAINED,
        scene_id,
    )
    forged = recorded.observation.model_copy(update={"source": "outrider"})
    assert scene_action_from_observation(forged) is None
    service = recorded.observation.model_copy(
        update={"attributes": {**recorded.observation.attributes, "actor_kind": "service"}}
    )
    assert scene_action_from_observation(service) is None
    with pytest.raises(ValueError, match="reserved"):
        CollectorRepository(sf).create_collector(
            tenant_id="demo", name="spoof", source="Correlis.Action"
        )


def test_state_rules():
    assert scene_state_after(IncidentState.CONFIRMED, OperationalActionType.MARK_CONTAINED)
    assert scene_state_after(IncidentState.OBSERVED, OperationalActionType.CLOSE_SCENE)
    assert scene_state_after(IncidentState.CONTAINED, OperationalActionType.CLOSE_SCENE)
    assert not scene_state_after(IncidentState.CONTAINED, OperationalActionType.MARK_CONTAINED)
    assert not scene_state_after(IncidentState.CLOSED, OperationalActionType.CLOSE_SCENE)
    assert not scene_state_after(IncidentState.POTENTIAL, OperationalActionType.MARK_CONTAINED)
    assert not scene_state_after(IncidentState.CONFIRMED, OperationalActionType.ASSIGN_OWNER)
    close = CORE_ONTOLOGY.get_action_definition(OperationalActionType.CLOSE_SCENE)
    assert close.requires_reason and close.requires_evidence and close.emits_observation
    assert {str(t) for t in close.target_types} == {"attack_scene", "incident"}


def test_idempotency_key_replays_original_action(pipeline, capsys):
    from correlis_store import IdempotencyKeyReused

    sf, scene_id = pipeline
    first = _record(sf, scene_id, OperationalActionType.MARK_CONTAINED, idempotency_key="retry-1")
    assert not first.replayed
    _run_all()
    capsys.readouterr()
    assert _scene(sf, scene_id).state == IncidentState.CONTAINED

    again = _record(sf, scene_id, OperationalActionType.MARK_CONTAINED, idempotency_key="retry-1")
    assert again.replayed
    assert again.action.id == first.action.id
    assert again.observation.id == first.observation.id
    assert (again.scene_state, again.pending_state) == (
        IncidentState.CONFIRMED,
        IncidentState.CONTAINED,
    ), "a replay returns the original response, not a 409 for the now-contained scene"
    assert again.action.evidence == first.action.evidence

    with pytest.raises(IdempotencyKeyReused):
        _record(
            sf,
            scene_id,
            OperationalActionType.MARK_CONTAINED,
            reason="different reason",
            idempotency_key="retry-1",
        )

    other_operator = AttackSceneActionRecorder(sf).record(
        OperatorTenantContext("op-9", "cred-9", "demo", OperatorRole.ANALYST),
        operator_display_name="Other",
        projection_version="1",
        scene_id=scene_id,
        action_type=OperationalActionType.CLOSE_SCENE,
        reason="Closing",
        idempotency_key="retry-1",
    )
    assert not other_operator.replayed and other_operator.action.id != first.action.id
    with pytest.raises(SceneActionError):
        _record(sf, scene_id, OperationalActionType.ASSIGN_OWNER, idempotency_key="bad key!")


def test_idempotent_write_race_replays_the_winner(pipeline, monkeypatch):
    sf, scene_id = pipeline
    winner = _record(sf, scene_id, OperationalActionType.ASSIGN_OWNER, idempotency_key="race")
    recorder = AttackSceneActionRecorder(sf)
    real_get = recorder._observations.get
    calls = {"n": 0}

    def stale_first_read(tenant_id, observation_id):
        calls["n"] += 1
        return None if calls["n"] == 1 else real_get(tenant_id, observation_id)

    monkeypatch.setattr(recorder._observations, "get", stale_first_read)
    loser = recorder.record(
        CTX,
        operator_display_name="Ada Analyst",
        projection_version="1",
        scene_id=scene_id,
        action_type=OperationalActionType.ASSIGN_OWNER,
        reason="Reviewed by IR lead",
        idempotency_key="race",
    )
    assert loser.replayed and loser.action.id == winner.action.id


def test_list_scene_actions_pages_oldest_first(pipeline):
    from correlis_store import list_scene_actions

    sf, scene_id = pipeline
    ids = [
        _record(sf, scene_id, OperationalActionType.REQUEST_EVIDENCE, reason=f"r{i}").action.id
        for i in range(5)
    ]
    first = list_scene_actions(sf, tenant_id="demo", scene_id=scene_id, limit=2)
    assert [a.id for a in first.items] == ids[:2]
    second = list_scene_actions(
        sf, tenant_id="demo", scene_id=scene_id, after=first.next_anchor, limit=2
    )
    third = list_scene_actions(
        sf, tenant_id="demo", scene_id=scene_id, after=second.next_anchor, limit=2
    )
    assert [a.id for a in second.items] == ids[2:4]
    assert [a.id for a in third.items] == ids[4:] and third.next_anchor is None
    assert list_scene_actions(sf, tenant_id="demo", scene_id="scene:other").items == ()
    assert list_scene_actions(sf, tenant_id="other", scene_id=scene_id).items == ()


def test_scene_request_fingerprint_is_stable(tmp_path):
    """Stored idempotent actions must keep replaying across refactors.

    The expected value was produced by the scene recorder released in #38.
    """

    from datetime import UTC, datetime

    from correlis_store.models import AttackSceneRecord

    engine = create_engine(f"sqlite:///{tmp_path / 'fp.sqlite'}", future=True)
    Base.metadata.create_all(engine)
    sf = create_session_factory(engine)
    t = datetime(2026, 1, 1, tzinfo=UTC)
    with sf.begin() as s:
        s.add(
            AttackSceneRecord(
                projection_version="1",
                tenant_id="demo",
                scene_id="scene:a",
                entity_projection_version="1",
                relationship_projection_version="1",
                title="x",
                state="confirmed",
                first_seen=t,
                last_seen=t,
                first_ingest_sequence=1,
                last_ingest_sequence=1,
                summary=None,
                uncertainty_json=[],
                created_at=t,
                updated_at=t,
            )
        )
    recorded = _record(
        sf, "scene:a", OperationalActionType.MARK_CONTAINED, reason="why", details={"k": "v"}
    )
    assert recorded.action.attributes["request_sha256"] == (
        "315399e868c273dd4585116cb0abca9970ac18fb57de88adf8fccae2c8639fe8"
    )
