from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest
from correlis_api.app import create_app
from correlis_api.settings import Settings
from correlis_store import OperatorRepository, OperatorRole
from correlis_store.models import (
    AttackSceneEntityRecord,
    AttackSceneObservationRecord,
    AttackSceneRecord,
    AttackSceneRelationshipRecord,
    AttackSceneStateTransitionRecord,
    Base,
    OperatorAuthEventRecord,
)
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session, sessionmaker

PEPPER = "non-production-test-pepper-value-32-bytes"
SCENARIOS = Path(__file__).parents[1] / "scenarios"
ALEMBIC_CONFIG = Path(__file__).parents[1] / "alembic.ini"
T1 = datetime(2026, 1, 1, 12, tzinfo=UTC)
T2 = datetime(2026, 1, 1, 13, tzinfo=UTC)
SEQ_MARKERS = (987654, 987655, 987656)
BASE = "/api/v1/tenants/{tenant}/attack-scene-projections/{version}/scenes"


def _scene(tenant: str, scene_id: str, state: str, version: str = "1") -> AttackSceneRecord:
    return AttackSceneRecord(
        projection_version=version,
        tenant_id=tenant,
        scene_id=scene_id,
        entity_projection_version="1",
        relationship_projection_version="1",
        title=f"Scene {scene_id}",
        state=state,
        first_seen=T1,
        last_seen=T2,
        first_ingest_sequence=SEQ_MARKERS[0],
        last_ingest_sequence=SEQ_MARKERS[2],
        summary="Exploit then compromise" if state == "confirmed" else None,
        uncertainty_json=["bounded"],
        created_at=T1,
        updated_at=T2,
    )


def _seed(factory) -> None:
    scope = {"projection_version": "1", "tenant_id": "tenant-a", "scene_id": "scene:a"}
    with factory.begin() as s:
        s.add_all(
            [
                _scene("tenant-a", "scene:a", "confirmed"),
                _scene("tenant-a", "scene:b", "observed"),
                _scene("tenant-a", "scene:c", "observed"),
                _scene("tenant-a", "scene:v2", "observed", version="2"),
                _scene("tenant-b", "scene:secret", "confirmed"),
                AttackSceneEntityRecord(
                    **scope,
                    entity_projection_version="1",
                    entity_id="asset-1",
                    first_seen=T1,
                    last_seen=T2,
                    first_ingest_sequence=SEQ_MARKERS[0],
                    last_ingest_sequence=SEQ_MARKERS[1],
                    created_at=T1,
                    updated_at=T2,
                ),
                AttackSceneRelationshipRecord(
                    **scope,
                    relationship_projection_version="1",
                    relationship_id="r" * 32,
                    first_seen=T1,
                    last_seen=T2,
                    first_ingest_sequence=SEQ_MARKERS[0],
                    last_ingest_sequence=SEQ_MARKERS[1],
                    created_at=T1,
                    updated_at=T2,
                ),
                AttackSceneObservationRecord(
                    **scope,
                    observation_id="obs-2",
                    ingest_sequence=SEQ_MARKERS[2],
                    event_time=T2,
                    created_at=T2,
                ),
                AttackSceneObservationRecord(
                    **scope,
                    observation_id="obs-1",
                    ingest_sequence=SEQ_MARKERS[1],
                    event_time=T1,
                    created_at=T1,
                ),
                AttackSceneStateTransitionRecord(
                    **scope,
                    ingest_sequence=SEQ_MARKERS[2],
                    trigger_observation_id="obs-2",
                    from_state="observed",
                    to_state="confirmed",
                    reason_code="COR-SEQ-002",
                    created_at=T2,
                ),
            ]
        )


@pytest.fixture
def env(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'scenes.sqlite'}", future=True)
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, class_=Session, expire_on_commit=False, future=True)
    _seed(factory)
    operators = OperatorRepository(factory)
    operators.create_operator(operator_id="op-1", display_name="Ada")
    operators.grant_tenant_role("op-1", "tenant-a", OperatorRole.VIEWER, granted_by="test")
    token = operators.issue_credential("op-1", name="t", pepper=PEPPER).token
    settings = Settings(
        scenario_dir=SCENARIOS,
        alembic_config_path=ALEMBIC_CONFIG,
        credential_pepper=PEPPER,
        query_default_page_size=2,
        query_max_page_size=3,
    )
    app = create_app(settings, engine=engine)
    with TestClient(app, headers={"Authorization": f"Bearer {token}"}) as client:
        yield client, factory


def _url(tenant="tenant-a", version="1", suffix=""):
    return BASE.format(tenant=tenant, version=version) + suffix


def _assert_no_sequences(payload) -> None:
    text = json.dumps(payload)
    assert "ingest_sequence" not in text
    assert not any(str(marker) in text for marker in SEQ_MARKERS)


def test_list_scenes_paginates_by_scene_id_and_filters_state(env):
    client, _ = env
    first = client.get(_url())
    assert first.status_code == 200
    body = first.json()
    assert body["tenant_id"] == "tenant-a"
    assert [s["scene_id"] for s in body["items"]] == ["scene:a", "scene:b"]
    assert body["page"] == {
        "limit": 2,
        "returned": 2,
        "has_more": True,
        "next_after_scene_id": "scene:b",
    }
    assert first.headers["X-Request-ID"] == body["request_id"]
    _assert_no_sequences(body)

    second = client.get(_url(), params={"after_scene_id": "scene:b"}).json()
    assert [s["scene_id"] for s in second["items"]] == ["scene:c"]
    assert second["page"]["has_more"] is False

    capped = client.get(_url(), params={"limit": 50}).json()
    assert capped["page"]["limit"] == 3
    observed = client.get(_url(), params={"state": "observed"}).json()
    assert [s["scene_id"] for s in observed["items"]] == ["scene:b", "scene:c"]
    other_version = client.get(_url(version="2")).json()
    assert [s["scene_id"] for s in other_version["items"]] == ["scene:v2"]
    assert client.get(_url(version="9")).json()["items"] == []


def test_get_scene_and_lineage(env):
    client, _ = env
    scene = client.get(_url(suffix="/scene:a"))
    assert scene.status_code == 200
    detail = scene.json()["scene"]
    assert detail["state"] == "confirmed"
    assert detail["summary"] == "Exploit then compromise"
    assert detail["uncertainty"] == ["bounded"]
    _assert_no_sequences(scene.json())

    lineage = client.get(_url(suffix="/scene:a/lineage"))
    assert lineage.status_code == 200
    body = lineage.json()
    assert body["scene"]["scene_id"] == "scene:a"
    assert [e["entity_id"] for e in body["entities"]] == ["asset-1"]
    assert [r["relationship_id"] for r in body["relationships"]] == ["r" * 32]
    assert [o["observation_id"] for o in body["observations"]] == ["obs-1", "obs-2"]
    assert body["state_transitions"] == [
        {
            "trigger_observation_id": "obs-2",
            "from_state": "observed",
            "to_state": "confirmed",
            "reason_code": "COR-SEQ-002",
            "created_at": body["state_transitions"][0]["created_at"],
        }
    ]
    _assert_no_sequences(body)


def test_missing_scene_and_other_tenants_look_identical(env):
    client, factory = env
    responses = [
        client.get(_url(suffix="/scene:missing")),
        client.get(_url(suffix="/scene:missing/lineage")),
        client.get(_url(tenant="tenant-b", suffix="/scene:secret")),
        client.get(_url(tenant="tenant-b", suffix="/scene:secret/lineage")),
        client.get(_url(tenant="tenant-b")),
        client.get(_url(version="2", suffix="/scene:a")),
    ]
    assert {r.status_code for r in responses} == {404}
    assert len({json.dumps(r.json(), sort_keys=True) for r in responses}) == 1
    assert "secret" not in " ".join(r.text for r in responses)
    with factory() as s:
        denied = s.scalars(
            select(OperatorAuthEventRecord).where(OperatorAuthEventRecord.tenant_id == "tenant-b")
        ).all()
    assert {e.reason_code for e in denied} == {"tenant_grant_missing"}


@pytest.mark.parametrize(
    ("path", "params"),
    [
        ("/api/v1/tenants/tenant-a/attack-scene-projections/bad%20v/scenes", {}),
        (BASE.format(tenant="tenant-a", version="1") + "/bad%20scene", {}),
        (BASE.format(tenant="tenant-a", version="1"), {"limit": 0}),
        (BASE.format(tenant="tenant-a", version="1"), {"state": "pwned"}),
        (BASE.format(tenant="tenant-a", version="1"), {"after_scene_id": "x y"}),
    ],
)
def test_invalid_parameters_are_rejected(env, path, params):
    client, _ = env
    assert client.get(path, params=params).status_code == 422


def test_scene_routes_require_operator_credentials(env):
    client, _ = env
    unauthenticated = client.get(_url(), headers={"Authorization": ""})
    assert unauthenticated.status_code == 401
    assert unauthenticated.json()["detail"]["code"] == "operator_credentials_required"
