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
        "next_cursor": None,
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
            # This fixture writes scene rows without the trigger observation itself.
            "trigger": None,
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


@pytest.fixture
def analyst(env):
    client, factory = env
    operators = OperatorRepository(factory)
    operators.create_operator(operator_id="op-2", display_name="Ian Responder")
    operators.grant_tenant_role("op-2", "tenant-a", OperatorRole.ANALYST, granted_by="test")
    token = operators.issue_credential("op-2", name="t", pepper=PEPPER).token
    with factory.begin() as s:
        s.add(_scene("tenant-a", "scene:closed", "closed"))
    return client, factory, {"Authorization": f"Bearer {token}"}


def test_analyst_records_scene_action(analyst):
    client, factory, headers = analyst
    response = client.post(
        _url(suffix="/scene:a/actions"),
        json={"type": "mark_contained", "reason": "Isolated web-01", "details": {"ticket": "IR-7"}},
        headers=headers,
    )
    assert response.status_code == 202
    body = response.json()
    assert body["tenant_id"] == "tenant-a"
    assert body["scene_state"] == "confirmed"
    assert body["pending_state"] == "contained"
    action = body["action"]
    assert action["type"] == "mark_contained" and action["scene_id"] == "scene:a"
    assert action["observation_id"] == f"action:{action['id']}"
    assert action["evidence_ids"] == [f"action-note:{action['id']}"]
    _assert_no_sequences(body)

    from correlis_store import ObservationRepository

    stored = ObservationRepository(factory).get("tenant-a", action["observation_id"])
    assert stored.subject.id == "identity:operator:op-2"
    assert stored.attributes["actor_display_name"] == "Ian Responder"
    assert stored.attributes["action_attributes"]["details"] == {"ticket": "IR-7"}
    assert stored.attributes["action_attributes"]["operator_role"] == "analyst"

    record_only = client.post(
        _url(suffix="/scene:b/actions"),
        json={"type": "request_evidence", "reason": "Need EDR timeline"},
        headers=headers,
    )
    assert record_only.status_code == 202
    assert record_only.json()["pending_state"] is None


def test_scene_action_errors(analyst):
    client, _, headers = analyst

    def post(suffix, payload, hdrs=headers):
        return client.post(_url(suffix=suffix), json=payload, headers=hdrs)

    viewer = post("/scene:a/actions", {"type": "close_scene", "reason": "x"}, hdrs={})
    assert viewer.status_code == 404
    assert viewer.json() == client.get(_url(suffix="/scene:missing")).json()

    missing = post("/scene:missing/actions", {"type": "close_scene", "reason": "x"})
    assert missing.status_code == 404
    other_tenant = client.post(
        _url(tenant="tenant-b", suffix="/scene:secret/actions"),
        json={"type": "close_scene", "reason": "x"},
        headers=headers,
    )
    assert other_tenant.status_code == 404

    conflict = post("/scene:closed/actions", {"type": "mark_contained", "reason": "x"})
    assert conflict.status_code == 409
    assert conflict.json()["detail"]["code"] == "scene_action_not_applicable"
    assert conflict.json()["detail"]["scene_state"] == "closed"

    not_allowed = post("/scene:a/actions", {"type": "rerun_rule", "reason": "x"})
    assert not_allowed.status_code == 422
    assert not_allowed.json()["detail"]["code"] == "scene_action_type_not_allowed"
    assert "close_scene" in not_allowed.json()["detail"]["allowed"]

    unknown_evidence = post(
        "/scene:a/actions",
        {"type": "mark_contained", "reason": "x", "evidence_ids": ["nope"]},
    )
    assert unknown_evidence.status_code == 422
    assert unknown_evidence.json()["detail"]["code"] == "scene_action_evidence_not_found"

    assert post("/scene:a/actions", {"type": "mark_contained", "reason": ""}).status_code == 422
    assert post("/scene:a/actions", {"type": "mark_contained", "reason": "  "}).status_code == 422
    assert post("/scene:a/actions", {"type": "bogus", "reason": "x"}).status_code == 422


def test_idempotency_key_header(analyst):
    client, _, headers = analyst
    url = _url(suffix="/scene:a/actions")
    payload = {"type": "mark_contained", "reason": "Isolated web-01"}
    keyed = {**headers, "Idempotency-Key": "ir-7-contain"}
    first = client.post(url, json=payload, headers=keyed)
    assert first.status_code == 202 and first.json()["replayed"] is False
    again = client.post(url, json=payload, headers=keyed)
    assert again.status_code == 200 and again.json()["replayed"] is True
    assert again.json()["action"] == first.json()["action"]
    reused = client.post(url, json={**payload, "reason": "other"}, headers=keyed)
    assert reused.status_code == 409
    assert reused.json()["detail"]["code"] == "idempotency_key_reused"
    bad = client.post(url, json=payload, headers={**headers, "Idempotency-Key": "has space"})
    assert bad.status_code == 422
    unkeyed = [client.post(url, json=payload, headers=headers) for _ in range(2)]
    assert unkeyed[0].json()["action"]["id"] != unkeyed[1].json()["action"]["id"]


def test_scene_action_history(analyst, monkeypatch):
    from correlis_store import analyst_actions as scene_actions

    monkeypatch.setattr(scene_actions, "_HISTORY_SCAN_BATCH", 2)
    client, _, headers = analyst

    def post(scene, payload):
        r = client.post(_url(suffix=f"/{scene}/actions"), json=payload, headers=headers)
        assert r.status_code == 202
        return r.json()["action"]["id"]

    a1 = post("scene:a", {"type": "assign_owner", "reason": "Owner", "details": {"owner": "ir"}})
    post("scene:b", {"type": "request_evidence", "reason": "b only"})
    post("scene:b", {"type": "request_evidence", "reason": "b only"})
    a2 = post("scene:a", {"type": "mark_contained", "reason": "Contain"})
    post("scene:b", {"type": "request_evidence", "reason": "b only"})
    a3 = post("scene:a", {"type": "request_evidence", "reason": "EDR timeline"})

    first = client.get(_url(suffix="/scene:a/actions"))
    assert first.status_code == 200
    body = first.json()
    assert body["scene_id"] == "scene:a"
    assert [i["id"] for i in body["items"]] == [a1, a2]
    assert body["page"]["has_more"] is True
    owner = body["items"][0]
    assert owner["type"] == "assign_owner"
    assert owner["actor"] == {
        "operator_id": "op-2",
        "display_name": "Ian Responder",
        "role": "analyst",
    }
    assert owner["details"] == {"owner": "ir"}
    assert owner["reason"] == "Owner"
    assert owner["evidence_ids"] == [f"action-note:{a1}"]
    assert owner["recorded_in_projection_version"] == "1"
    assert owner["scene_state_at_request"] == "confirmed"
    assert owner["expected_state"] is None
    assert body["items"][1]["expected_state"] == "contained"
    text = first.text
    assert "cred" not in text and "request_sha256" not in text
    _assert_no_sequences(body)

    second = client.get(
        _url(suffix="/scene:a/actions"), params={"cursor": body["page"]["next_cursor"]}
    ).json()
    assert [i["id"] for i in second["items"]] == [a3]
    assert second["page"] == {"limit": 2, "returned": 1, "has_more": False, "next_cursor": None}

    wrong_scene = client.get(
        _url(suffix="/scene:b/actions"), params={"cursor": body["page"]["next_cursor"]}
    )
    assert wrong_scene.status_code == 422
    assert wrong_scene.json()["detail"]["code"] == "invalid_cursor"
    assert client.get(_url(suffix="/scene:a/actions"), params={"cursor": "junk"}).status_code == 422
    assert client.get(_url(suffix="/scene:missing/actions")).status_code == 404
    assert client.get(_url(tenant="tenant-b", suffix="/scene:secret/actions")).status_code == 404
    assert client.get(_url(suffix="/scene:c/actions")).json()["items"] == []
