"""Attack Scene policy v2: analyst-disputed relationships are pruned from scenes."""

from __future__ import annotations

from pathlib import Path

import pytest
from correlis_api.scenarios import ScenarioRepository
from correlis_schema import IncidentState, OperationalActionType
from correlis_store import (
    AttackSceneActionRecorder,
    AttackSceneRepository,
    ObservationRepository,
    OperatorRole,
    OperatorTenantContext,
    RelationshipActionRecorder,
    RelationshipRepository,
    create_session_factory,
)
from correlis_store.models import Base
from sqlalchemy import create_engine

from services.api.src.correlis_api import admin

SCENARIOS = Path(__file__).parents[1] / "scenarios"
CTX = OperatorTenantContext("op-1", "cred-1", "demo", OperatorRole.ANALYST)
PROJECTORS = (
    "entity-projection",
    "relationship-projection",
    "correlation-projection",
    "attack-scene-projection",
)


class _Handle:
    def dispose(self):
        pass


def _cli(*args: str) -> None:
    assert admin.main(list(args)) == 0


def _register_scene_version(version: str, policy_version: str | None = None) -> None:
    extra = ("--policy-version", policy_version) if policy_version else ()
    _cli(
        "attack-scene-projection",
        "register",
        "--version",
        version,
        "--entity-projection-version",
        "1",
        "--relationship-projection-version",
        "1",
        "--correlation-projection-version",
        "1",
        *extra,
    )


def _run(*scene_versions: str) -> None:
    for projector in PROJECTORS[:3]:
        _cli(projector, "run", "--version", "1", "--limit", "500")
    for version in scene_versions or ("1",):
        _cli("attack-scene-projection", "run", "--version", version, "--limit", "500")


@pytest.fixture
def env(tmp_path, monkeypatch, capsys):
    engine = create_engine(f"sqlite:///{tmp_path / 'prune.sqlite'}", future=True)
    Base.metadata.create_all(engine)
    sf = create_session_factory(engine)
    monkeypatch.setattr(admin, "_session_resources", lambda: (_Handle(), sf))
    for observation in ScenarioRepository(SCENARIOS).load("initial-access-demo"):
        ObservationRepository(sf).put(observation)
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
    _register_scene_version("1")  # the default policy: correlis-root-chain/2
    _run()
    capsys.readouterr()
    members = _members(_lineage(sf))
    rels = RelationshipRepository(sf).list_relationships("1", "demo", limit=100).items
    by_type = {r.relationship_type: r.relationship_id for r in rels if r.relationship_id in members}
    assert set(by_type) == {"has_vulnerability", "exploited", "compromised", "moved_laterally_to"}
    by_type["all"] = members
    yield sf, by_type, capsys
    engine.dispose()


def _review(sf, rel_id, action: OperationalActionType, reason="analyst judgement"):
    RelationshipActionRecorder(sf).record(
        CTX,
        operator_display_name="Ada",
        relationship_projection_version="1",
        relationship_id=rel_id,
        action_type=action,
        reason=reason,
    )


def _lineage(sf, version="1"):
    repo = AttackSceneRepository(sf)
    (scene,) = repo.list_scenes(projection_version=version, tenant_id="demo")
    return repo.get_lineage(projection_version=version, tenant_id="demo", scene_id=scene.scene_id)


def _members(lineage):
    return {m.relationship_id for m in lineage.relationships}


REJECT = OperationalActionType.REJECT_RELATIONSHIP
SUPPRESS = OperationalActionType.SUPPRESS_RELATIONSHIP
CONFIRM = OperationalActionType.CONFIRM_RELATIONSHIP


def test_disputed_compromise_prunes_its_chain_and_lowers_state_until_restored(env):
    sf, rel, capsys = env
    before = _lineage(sf)
    assert before.scene.state == IncidentState.CONFIRMED
    assert _members(before) == rel["all"]
    lateral_target = "asset:db-01"
    assert lateral_target in {e.entity_id for e in before.entities}

    _review(sf, rel["compromised"], REJECT)
    _run()
    pruned = _lineage(sf)
    assert _members(pruned) == {rel["exploited"], rel["has_vulnerability"]}, (
        "the rejected compromise and the lateral movement it supported leave the scene"
    )
    assert lateral_target not in {e.entity_id for e in pruned.entities}
    assert len(pruned.observations) < len(before.observations)
    assert pruned.scene.state == IncidentState.OBSERVED
    assert pruned.scene.withdrawn_reason is None
    last = pruned.state_transitions[-1]
    assert (last.from_state, last.to_state, last.reason_code) == (
        IncidentState.CONFIRMED,
        IncidentState.OBSERVED,
        "analyst_review_disputed",
    )
    assert any(
        t.reason_code == "deterministic_compromise_confirmed" for t in pruned.state_transitions
    ), "history keeps the original confirmation"

    _review(sf, rel["compromised"], CONFIRM, reason="EDR shows the shell")
    _run()
    restored = _lineage(sf)
    assert _members(restored) == rel["all"]
    assert restored.scene.state == IncidentState.CONFIRMED
    assert restored.state_transitions[-1].reason_code == "analyst_review_restored"
    capsys.readouterr()


def test_disputed_root_or_root_support_withdraws_the_scene(env):
    sf, rel, capsys = env
    _review(sf, rel["has_vulnerability"], SUPPRESS, reason="scanner false positive")
    _run()
    withdrawn = _lineage(sf)
    assert withdrawn.scene.withdrawn_reason == "root_support_disputed"
    assert withdrawn.scene.withdrawn_at is not None
    assert _members(withdrawn) == rel["all"], "the last membership is kept for review"
    repo = AttackSceneRepository(sf)
    assert repo.list_scenes(projection_version="1", tenant_id="demo", include_withdrawn=False) == ()

    _review(sf, rel["exploited"], REJECT, reason="authorized pen test")
    _run()
    assert _lineage(sf).scene.withdrawn_reason == "root_relationship_rejected"

    _review(sf, rel["exploited"], CONFIRM)
    _review(sf, rel["has_vulnerability"], CONFIRM)
    _run()
    back = _lineage(sf)
    assert back.scene.withdrawn_reason is None and back.scene.withdrawn_at is None
    assert back.scene.state == IncidentState.CONFIRMED
    assert repo.list_scenes(projection_version="1", tenant_id="demo", include_withdrawn=False)
    capsys.readouterr()


def test_analyst_states_survive_pruning(env):
    sf, rel, capsys = env
    scene_id = _lineage(sf).scene.scene_id
    AttackSceneActionRecorder(sf).record(
        CTX,
        operator_display_name="Ada",
        projection_version="1",
        scene_id=scene_id,
        action_type=OperationalActionType.MARK_CONTAINED,
        reason="host isolated",
    )
    _run()
    assert _lineage(sf).scene.state == IncidentState.CONTAINED
    _review(sf, rel["compromised"], REJECT)
    _run()
    after = _lineage(sf)
    assert after.scene.state == IncidentState.CONTAINED
    assert rel["compromised"] not in _members(after)
    capsys.readouterr()


def test_rebuild_reproduces_the_incremental_result(env):
    sf, rel, capsys = env
    _review(sf, rel["compromised"], REJECT)
    _run()
    _review(sf, rel["has_vulnerability"], SUPPRESS)
    _run()
    _review(sf, rel["has_vulnerability"], CONFIRM)
    _run()
    _register_scene_version("2")
    _run("1", "2")

    def snapshot(version):
        lineage = _lineage(sf, version)
        return (
            lineage.scene.scene_id,
            lineage.scene.state,
            lineage.scene.withdrawn_reason,
            _members(lineage),
            {e.entity_id for e in lineage.entities},
            {o.observation_id for o in lineage.observations},
            [
                (t.ingest_sequence, t.from_state, t.to_state, t.reason_code)
                for t in lineage.state_transitions
            ],
        )

    assert snapshot("1") == snapshot("2")
    assert snapshot("2")[1] == IncidentState.OBSERVED
    capsys.readouterr()


def test_policy_v1_still_only_annotates(env):
    sf, rel, capsys = env
    _register_scene_version("legacy", policy_version="1")
    _review(sf, rel["exploited"], REJECT)
    _review(sf, rel["compromised"], REJECT)
    _run("1", "legacy")
    legacy = _lineage(sf, "legacy")
    assert legacy.scene.state == IncidentState.CONFIRMED
    assert legacy.scene.withdrawn_reason is None
    assert _members(legacy) == rel["all"]
    assert _lineage(sf, "1").scene.withdrawn_reason == "root_relationship_rejected"
    capsys.readouterr()


def test_scene_api_hides_withdrawn_scenes_unless_asked(env):
    from correlis_api.app import create_app
    from correlis_api.settings import Settings
    from correlis_store import OperatorRepository
    from fastapi.testclient import TestClient

    sf, rel, capsys = env
    pepper = "non-production-test-pepper-value-32-bytes"
    operators = OperatorRepository(sf)
    operators.create_operator(operator_id="vic", display_name="Vic")
    operators.grant_tenant_role("vic", "demo", OperatorRole.VIEWER, granted_by="t")
    token = operators.issue_credential("vic", name="t", pepper=pepper).token
    settings = Settings(
        scenario_dir=SCENARIOS,
        alembic_config_path=SCENARIOS.parent / "alembic.ini",
        credential_pepper=pepper,
    )
    engine = sf.kw["bind"]
    url = "/api/v1/tenants/demo/attack-scene-projections/1/scenes"
    with TestClient(create_app(settings, engine=engine)) as client:
        headers = {"Authorization": f"Bearer {token}"}
        (scene,) = client.get(url, headers=headers).json()["items"]
        assert scene["withdrawn"] is None
        _review(sf, rel["exploited"], REJECT, reason="authorized pen test")
        _run()
        assert client.get(url, headers=headers).json()["items"] == []
        (shown,) = client.get(url, params={"include_withdrawn": "true"}, headers=headers).json()[
            "items"
        ]
        assert shown["withdrawn"]["reason_code"] == "root_relationship_rejected"
        detail = client.get(f"{url}/{shown['scene_id']}/lineage", headers=headers).json()
        assert detail["scene"]["withdrawn"]["reason_code"] == "root_relationship_rejected"
        assert detail["scene"]["review_summary"]["root_review_status"] == "rejected"
    capsys.readouterr()


def test_lineage_describes_what_triggered_each_transition(env):
    from correlis_api.app import create_app
    from correlis_api.settings import Settings
    from correlis_store import OperatorRepository
    from fastapi.testclient import TestClient

    sf, rel, capsys = env
    scene_id = _lineage(sf).scene.scene_id
    _review(sf, rel["compromised"], REJECT, reason="not a real shell")
    AttackSceneActionRecorder(sf).record(
        CTX,
        operator_display_name="Ada",
        projection_version="1",
        scene_id=scene_id,
        action_type=OperationalActionType.MARK_CONTAINED,
        reason="host isolated",
    )
    _run()
    pepper = "non-production-test-pepper-value-32-bytes"
    operators = OperatorRepository(sf)
    operators.create_operator(operator_id="vic", display_name="Vic")
    operators.grant_tenant_role("vic", "demo", OperatorRole.VIEWER, granted_by="t")
    token = operators.issue_credential("vic", name="t", pepper=pepper).token
    settings = Settings(
        scenario_dir=SCENARIOS,
        alembic_config_path=SCENARIOS.parent / "alembic.ini",
        credential_pepper=pepper,
    )
    url = f"/api/v1/tenants/demo/attack-scene-projections/1/scenes/{scene_id}/lineage"
    with TestClient(create_app(settings, engine=sf.kw["bind"])) as client:
        body = client.get(url, headers={"Authorization": f"Bearer {token}"}).json()
    members = {o["observation_id"]: o["event_time"] for o in body["observations"]}
    summary = [
        (
            t["to_state"],
            t["reason_code"],
            t["trigger"]["kind"],
            t["trigger"]["action_type"],
            t["trigger"]["target_type"],
            t["trigger"]["actor_display_name"],
        )
        for t in body["state_transitions"]
    ]
    assert summary == [
        ("observed", "deterministic_exploit_observed", "observation", None, None, None),
        ("confirmed", "deterministic_compromise_confirmed", "observation", None, None, None),
        (
            "observed",
            "analyst_review_disputed",
            "analyst_action",
            "reject_relationship",
            "relationship",
            "Ada",
        ),
        (
            "contained",
            "analyst_marked_contained",
            "analyst_action",
            "mark_contained",
            "attack_scene",
            "Ada",
        ),
    ]
    automatic = body["state_transitions"][0]
    from datetime import datetime as _dt

    def _naive(value):
        return _dt.fromisoformat(value.replace("Z", "+00:00")).replace(tzinfo=None)

    assert _naive(automatic["trigger"]["occurred_at"]) == _naive(
        members[automatic["trigger_observation_id"]]
    )
    review = body["state_transitions"][2]
    assert review["trigger"]["target_id"] == rel["compromised"]
    assert review["trigger_observation_id"] not in members, "analyst actions are not scene members"
    capsys.readouterr()
