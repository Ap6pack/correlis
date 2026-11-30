from __future__ import annotations

import importlib.util
import sys
from datetime import UTC, datetime
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from correlis_api.app import create_app
from correlis_api.scenarios import ScenarioRepository
from correlis_api.settings import Settings
from correlis_store import (
    ObservationRepository,
    OperatorRepository,
    OperatorRole,
    create_session_factory,
)
from correlis_store.models import ObservationIngestEntryRecord, ProjectorFailureRecord
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select

ROOT = Path(__file__).parents[1]
PEPPER = "non-production-test-pepper-value-32-bytes"
BASE = "/api/v1/tenants/demo/admin"


def _load_demo():
    spec = importlib.util.spec_from_file_location(
        "correlis_demo_admin", ROOT / "scripts" / "demo.py"
    )
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def env(tmp_path, monkeypatch):
    url = f"sqlite:///{tmp_path / 'admin.sqlite'}"
    monkeypatch.setenv("CORRELIS_DATABASE_URL", url)
    command.upgrade(Config(str(ROOT / "alembic.ini")), "head")
    engine = create_engine(url, future=True)
    settings = Settings(
        scenario_dir=ROOT / "scenarios",
        alembic_config_path=ROOT / "alembic.ini",
        credential_pepper=PEPPER,
        database_url=url,
    )
    with TestClient(create_app(settings, engine=engine)) as client:

        def transport(method, path, *, token=None, body=None, raw=None):
            headers = {"Authorization": f"Bearer {token}"} if token else {}
            response = client.request(method, path, json=body, headers=headers)
            return response.status_code, response.json()

        sf = create_session_factory(engine)
        _load_demo().run_demo(transport, sf, pepper=PEPPER, log=lambda _: None)
        operators = OperatorRepository(sf)
        headers = {}
        for operator_id, role in (
            ("root", OperatorRole.ADMIN),
            ("ana", OperatorRole.ANALYST),
            ("vic", OperatorRole.VIEWER),
        ):
            operators.create_operator(operator_id=operator_id, display_name=operator_id.title())
            operators.grant_tenant_role(operator_id, "demo", role, granted_by="bootstrap")
            token = operators.issue_credential(operator_id, name="t", pepper=PEPPER).token
            headers[operator_id] = {"Authorization": f"Bearer {token}"}
        operators.create_operator(operator_id="newbie", display_name="Newbie")
        yield client, sf, headers
    engine.dispose()


def _observation(source, tenant, new_id):
    return source.model_copy(update={"id": new_id, "tenant_id": tenant})


def test_admin_routes_require_the_admin_role(env):
    client, _, headers = env
    for path in ("/projectors", "/projector-failures", "/grants", "/grant-events"):
        assert client.get(BASE + path, headers=headers["root"]).status_code == 200, path
        for who in ("ana", "vic"):
            assert client.get(BASE + path, headers=headers[who]).status_code == 404, (path, who)
        assert client.get(BASE + path).status_code == 401
    assert (
        client.put(
            f"{BASE}/grants/newbie", json={"role": "viewer"}, headers=headers["ana"]
        ).status_code
        == 404
    )
    assert client.delete(f"{BASE}/grants/vic", headers=headers["ana"]).status_code == 404
    assert (
        client.get("/api/v1/tenants/other/admin/grants", headers=headers["root"]).status_code == 404
    )


def test_projector_status_is_tenant_scoped(env):
    client, sf, headers = env
    body = client.get(f"{BASE}/projectors", headers=headers["root"]).json()
    by_name = {i["name"]: i for i in body["items"]}
    assert set(by_name) == {
        "entity-projection",
        "relationship-projection",
        "correlation-projection",
        "attack-scene-projection",
    }
    assert all(i["tenant_backlog"] == 0 and i["status"] == "idle" for i in body["items"])
    assert by_name["attack-scene-projection"]["config"] == {
        "entity_projection_version": "1",
        "relationship_projection_version": "1",
        "correlation_projection_version": "1",
        "policy": "correlis-root-chain/2",
        "prunes_disputed_relationships": True,
    }
    assert by_name["correlation-projection"]["config"]["ruleset"] == "correlis-sequence/3"
    assert by_name["entity-projection"]["config"] is None
    assert "last_processed_sequence" not in by_name["entity-projection"], "no global sequence"

    sample = ScenarioRepository(ROOT / "scenarios").load("initial-access-demo")[0]
    repo = ObservationRepository(sf)
    repo.put(_observation(sample, "other", "other-1"))
    repo.put(_observation(sample, "other", "other-2"))
    repo.put(_observation(sample, "demo", "demo-extra"))
    items = client.get(f"{BASE}/projectors", headers=headers["root"]).json()["items"]
    assert {i["tenant_backlog"] for i in items} == {1}, "other tenants' ingestion is not counted"

    with sf() as s:
        sequences = dict(
            s.execute(
                select(
                    ObservationIngestEntryRecord.observation_id,
                    ObservationIngestEntryRecord.ingest_sequence,
                )
            ).all()
        )
        now = datetime.now(UTC)
        for tenant, obs in (("demo", "demo-extra"), ("other", "other-1")):
            s.add(
                ProjectorFailureRecord(
                    projector_name="entity-projection",
                    projector_version="1",
                    ingest_sequence=sequences[obs],
                    tenant_id=tenant,
                    observation_id=obs,
                    status="active",
                    attempt_count=2,
                    error_code="projection_invariant",
                    error_type="ProjectionInvariantError",
                    safe_message=f"bad input in {tenant}",
                    first_failed_at=now,
                    last_failed_at=now,
                    resolved_at=None,
                )
            )
        s.commit()
    failures = client.get(f"{BASE}/projector-failures", headers=headers["root"]).json()["items"]
    assert [(f["observation_id"], f["safe_message"]) for f in failures] == [
        ("demo-extra", "bad input in demo")
    ]
    assert "ingest_sequence" not in failures[0]
    assert (
        client.get(f"{BASE}/projector-failures?status=resolved", headers=headers["root"]).json()[
            "items"
        ]
        == []
    )
    entity = next(
        i
        for i in client.get(f"{BASE}/projectors", headers=headers["root"]).json()["items"]
        if i["name"] == "entity-projection"
    )
    assert entity["tenant_active_failures"] == 1


def test_grant_management_is_audited_and_keeps_an_admin(env):
    client, sf, headers = env
    root = headers["root"]

    def put(operator_id, role, who=root):
        return client.put(f"{BASE}/grants/{operator_id}", json={"role": role}, headers=who)

    granted = put("newbie", "viewer")
    assert granted.status_code == 200 and granted.json()["change"] == "granted"
    assert granted.json()["grant"]["granted_by"] == "root"
    assert put("newbie", "viewer").json()["change"] == "unchanged"
    assert put("newbie", "analyst").json()["change"] == "role_changed"
    assert put("ghost", "viewer").status_code == 404
    assert put("newbie", "owner").status_code == 422
    assert (
        client.put(
            f"{BASE}/grants/newbie", json={"role": "viewer", "x": 1}, headers=root
        ).status_code
        == 422
    )

    sole = put("root", "analyst")
    assert sole.status_code == 409 and sole.json()["detail"]["code"] == "last_tenant_administrator"
    assert client.delete(f"{BASE}/grants/root", headers=root).status_code == 409

    # A disabled administrator does not count toward keeping the tenant administered.
    assert put("newbie", "admin").json()["change"] == "role_changed"
    OperatorRepository(sf).disable_operator("newbie")
    assert put("root", "viewer").status_code == 409
    OperatorRepository(sf).enable_operator("newbie")
    assert client.delete(f"{BASE}/grants/vic", headers=root).status_code == 204
    assert client.delete(f"{BASE}/grants/vic", headers=root).status_code == 404
    assert put("root", "viewer").json()["change"] == "role_changed", "another admin now exists"
    assert client.get(f"{BASE}/grants", headers=root).status_code == 404, "root is no longer admin"

    newbie_token = OperatorRepository(sf).issue_credential("newbie", name="t", pepper=PEPPER).token
    newbie = {"Authorization": f"Bearer {newbie_token}"}
    grants = client.get(f"{BASE}/grants", headers=newbie).json()["items"]
    assert {(g["operator_id"], g["role"]) for g in grants} >= {
        ("root", "viewer"),
        ("newbie", "admin"),
        ("ana", "analyst"),
    }
    assert all(g["operator_id"] != "vic" for g in grants)
    events = client.get(f"{BASE}/grant-events", headers=newbie).json()["items"]
    assert [
        (e["operator_id"], e["action"], e["from_role"], e["to_role"], e["actor_operator_id"])
        for e in events
    ] == [
        ("root", "role_changed", "admin", "viewer", "root"),
        ("vic", "revoked", "viewer", None, "root"),
        ("newbie", "role_changed", "analyst", "admin", "root"),
        ("newbie", "role_changed", "viewer", "analyst", "root"),
        ("newbie", "granted", None, "viewer", "root"),
    ]
    assert all(e["request_id"] for e in events)


def test_collector_administration(env):
    from correlis_store import CollectorRepository

    client, sf, headers = env
    root = headers["root"]
    for who in ("ana", "vic"):
        assert client.get(f"{BASE}/collectors", headers=headers[who]).status_code == 404
        assert client.get(f"{BASE}/collector-events", headers=headers[who]).status_code == 404
        assert (
            client.post(
                f"{BASE}/collectors/demo-suricata/disable", headers=headers[who]
            ).status_code
            == 404
        )

    collectors = CollectorRepository(sf)
    collectors.create_collector(tenant_id="other", collector_id="x", name="X", source="suricata")
    foreign = collectors.issue_credential("other", "x", name="t", pepper=PEPPER).credential
    fresh = collectors.issue_credential("demo", "demo-suricata", name="fresh", pepper=PEPPER)
    bearer = {"Authorization": f"Bearer {fresh.token}"}
    readback = "/api/v1/observations?limit=1"
    assert client.get(readback, headers=bearer).status_code == 200

    items = {
        c["collector_id"]: c for c in client.get(f"{BASE}/collectors", headers=root).json()["items"]
    }
    assert "demo-suricata" in items and all(cid.startswith("demo-") for cid in items)
    suricata = items["demo-suricata"]
    assert suricata["source"] == "suricata" and suricata["status"] == "enabled"
    assert suricata["latest_event_time"] is not None
    assert suricata["last_authenticated_at"] is not None
    states = {c["name"]: c["state"] for c in suricata["credentials"]}
    assert states["fresh"] == "active"
    assert "x" not in items, "other tenants' collectors are not listed"
    assert all("secret" not in str(c) and "digest" not in str(c) for c in suricata["credentials"])

    revoke = f"{BASE}/collectors/demo-suricata/credentials/{fresh.credential.credential_id}/revoke"
    assert client.post(revoke, headers=root).json()["change"] == "changed"
    assert client.post(revoke, headers=root).json()["change"] == "unchanged"
    assert client.get(readback, headers=bearer).status_code == 401
    after = next(
        c
        for c in client.get(f"{BASE}/collectors", headers=root).json()["items"]
        if c["collector_id"] == "demo-suricata"
    )
    assert {c["name"]: c["state"] for c in after["credentials"]}["fresh"] == "revoked"
    assert after["auth_failures_24h"] >= 1

    wrong_collector = (
        f"{BASE}/collectors/demo-edr/credentials/{fresh.credential.credential_id}/revoke"
    )
    assert client.post(wrong_collector, headers=root).status_code == 404
    other_tenant = f"{BASE}/collectors/x/credentials/{foreign.credential_id}/revoke"
    assert client.post(other_tenant, headers=root).status_code == 404
    assert client.post(f"{BASE}/collectors/x/disable", headers=root).status_code == 404

    second = collectors.issue_credential("demo", "demo-suricata", name="second", pepper=PEPPER)
    second_bearer = {"Authorization": f"Bearer {second.token}"}
    assert (
        client.post(f"{BASE}/collectors/demo-suricata/disable", headers=root).json()["change"]
        == "changed"
    )
    assert client.get(readback, headers=second_bearer).status_code == 401, (
        "disabled collectors cannot sign in"
    )
    assert (
        client.post(f"{BASE}/collectors/demo-suricata/disable", headers=root).json()["change"]
        == "unchanged"
    )
    assert (
        client.post(f"{BASE}/collectors/demo-suricata/enable", headers=root).json()["change"]
        == "changed"
    )
    assert client.get(readback, headers=second_bearer).status_code == 200

    events = client.get(f"{BASE}/collector-events", headers=root).json()["items"]
    assert [(e["collector_id"], e["action"], e["actor_operator_id"]) for e in events] == [
        ("demo-suricata", "collector_enabled", "root"),
        ("demo-suricata", "collector_disabled", "root"),
        ("demo-suricata", "credential_revoked", "root"),
    ]
    assert events[2]["credential_id"] == fresh.credential.credential_id
    assert all(e["request_id"] for e in events)
