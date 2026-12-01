from __future__ import annotations

import hashlib
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from correlis_api.app import create_app
from correlis_api.settings import Settings
from correlis_store import OperatorRepository, OperatorRole
from correlis_store.models import (
    AttackSceneEntityRecord,
    AttackSceneRecord,
    AttackSceneRelationshipRecord,
    Base,
    EntityRecord,
)
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

PEPPER = "non-production-test-pepper-value-32-bytes"
ROOT = Path(__file__).parents[1]
DAY = datetime(2026, 3, 1, tzinfo=UTC)
URL = "/api/v1/tenants/acme/attack-scene-projections/1/scenes"

# scene id -> (first_seen day offset, last_seen day offset, entities, member relationships)
SCENES = {
    "scene:alpha": (
        0,
        1,
        {"ip:203.0.113.44": "Attacker", "asset:web-01": "Public Web Server"},
        ["r1"],
    ),
    "scene:bravo": (2, 5, {"asset:db-01": "Payroll_DB 100%"}, ["r2"]),
    "scene:charlie": (4, 9, {"user:alice": "Alice"}, ["r3", "r4"]),
    "scene:delta": (10, 11, {"asset:web-02": "Public Web Server B"}, ["r5"]),
}


def _seed(factory):
    with factory() as s:
        for scene_id, (first, last, entities, rels) in SCENES.items():
            s.add(
                AttackSceneRecord(
                    projection_version="1",
                    tenant_id="acme",
                    scene_id=scene_id,
                    entity_projection_version="1",
                    relationship_projection_version="1",
                    title=f"Scene {scene_id}",
                    state="observed",
                    first_seen=DAY + timedelta(days=first),
                    last_seen=DAY + timedelta(days=last),
                    first_ingest_sequence=1,
                    last_ingest_sequence=2,
                    summary=None,
                    uncertainty_json=[],
                    created_at=DAY,
                    updated_at=DAY,
                    withdrawn_at=DAY if scene_id == "scene:delta" else None,
                    withdrawn_reason="root_relationship_rejected"
                    if scene_id == "scene:delta"
                    else None,
                )
            )
            span = {
                "first_seen": DAY,
                "last_seen": DAY,
                "first_ingest_sequence": 1,
                "last_ingest_sequence": 2,
                "created_at": DAY,
                "updated_at": DAY,
            }
            for entity_id, label in entities.items():
                s.add(
                    AttackSceneEntityRecord(
                        projection_version="1",
                        tenant_id="acme",
                        scene_id=scene_id,
                        entity_projection_version="1",
                        entity_id=entity_id,
                        **span,
                    )
                )
                if (
                    s.get(
                        EntityRecord,
                        {"projection_version": "1", "tenant_id": "acme", "entity_id": entity_id},
                    )
                    is None
                ):
                    s.add(_entity(entity_id, label))
            for rid in rels:
                s.add(
                    AttackSceneRelationshipRecord(
                        projection_version="1",
                        tenant_id="acme",
                        scene_id=scene_id,
                        relationship_projection_version="1",
                        relationship_id=rid,
                        **span,
                    )
                )
        # Another tenant's scene with a matching entity must never appear.
        s.add(
            AttackSceneRecord(
                projection_version="1",
                tenant_id="other",
                scene_id="scene:secret",
                entity_projection_version="1",
                relationship_projection_version="1",
                title="secret",
                state="observed",
                first_seen=DAY,
                last_seen=DAY,
                first_ingest_sequence=1,
                last_ingest_sequence=2,
                summary=None,
                uncertainty_json=[],
                created_at=DAY,
                updated_at=DAY,
            )
        )
        s.commit()


def _entity(entity_id: str, label: str) -> EntityRecord:
    columns = {c.name for c in EntityRecord.__table__.columns}
    values = {
        "projection_version": "1",
        "tenant_id": "acme",
        "entity_id": entity_id,
        "canonical_key": hashlib.sha256(entity_id.encode()).hexdigest(),
        "entity_type": "asset",
        "label": label,
        "attributes_json": {},
        "ontology_name": "core",
        "ontology_version": "1",
        "first_seen": DAY,
        "last_seen": DAY,
        "first_ingest_sequence": 1,
        "last_ingest_sequence": 1,
        "latest_claim_event_time": DAY,
        "latest_claim_ingest_sequence": 1,
        "created_at": DAY,
        "updated_at": DAY,
    }
    return EntityRecord(**{k: v for k, v in values.items() if k in columns})


@pytest.fixture
def client(tmp_path, monkeypatch):
    engine = create_engine(f"sqlite:///{tmp_path / 'search.sqlite'}", future=True)
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, class_=Session, expire_on_commit=False, future=True)
    _seed(factory)
    import correlis_api.attack_scenes as scenes_module

    monkeypatch.setattr(
        scenes_module,
        "disputed_relationships_as_of",
        lambda session, *, tenant_id, through_ingest_sequence: (
            {"r3": "rejected"} if tenant_id == "acme" else {}
        ),
    )
    operators = OperatorRepository(factory)
    operators.create_operator(operator_id="vic", display_name="Vic")
    operators.grant_tenant_role("vic", "acme", OperatorRole.VIEWER, granted_by="t")
    token = operators.issue_credential("vic", name="t", pepper=PEPPER).token
    settings = Settings(
        scenario_dir=ROOT / "scenarios",
        alembic_config_path=ROOT / "alembic.ini",
        credential_pepper=PEPPER,
    )
    with TestClient(
        create_app(settings, engine=engine), headers={"Authorization": f"Bearer {token}"}
    ) as c:
        yield c


def ids(client, **params):
    response = client.get(URL, params=params)
    assert response.status_code == 200, response.text
    return [s["scene_id"] for s in response.json()["items"]]


def test_text_search_matches_entity_ids_and_labels(client):
    assert ids(client, q="web server") == ["scene:alpha"], "label match, case-insensitive"
    assert ids(client, q="203.0.113") == ["scene:alpha"], "entity ID match"
    assert ids(client, q="ALICE") == ["scene:charlie"]
    assert ids(client, q="100%") == ["scene:bravo"], "LIKE wildcards are literal"
    assert ids(client, q="payroll_") == ["scene:bravo"]
    assert ids(client, q="payroll%") == []
    assert ids(client, q="nothing-matches") == []
    assert ids(client, q="web server", include_withdrawn="true") == ["scene:alpha", "scene:delta"]


def test_time_window_keeps_overlapping_scenes(client):
    window = {
        "seen_from": (DAY + timedelta(days=3)).isoformat(),
        "seen_to": (DAY + timedelta(days=4)).isoformat(),
    }
    assert ids(client, **window) == ["scene:bravo", "scene:charlie"]
    assert ids(client, seen_from=(DAY + timedelta(days=6)).isoformat()) == ["scene:charlie"]
    assert ids(client, seen_to=(DAY + timedelta(hours=12)).isoformat()) == ["scene:alpha"]
    naive = client.get(URL, params={"seen_from": "2026-03-01T00:00:00"})
    assert naive.status_code == 422 and naive.json()["detail"]["code"] == "invalid_time"
    backwards = client.get(
        URL, params={"seen_from": window["seen_to"], "seen_to": window["seen_from"]}
    )
    assert backwards.json()["detail"]["code"] == "invalid_time_window"


def test_disputed_filter_and_recent_sort_with_cursor(client):
    assert ids(client, disputed="true") == ["scene:charlie"]
    assert ids(client, disputed="false") == ["scene:alpha", "scene:bravo"]
    assert ids(client, sort="recent") == ["scene:charlie", "scene:bravo", "scene:alpha"]

    first = client.get(URL, params={"sort": "recent", "limit": 2}).json()
    assert [s["scene_id"] for s in first["items"]] == ["scene:charlie", "scene:bravo"]
    assert first["page"]["has_more"] and first["page"]["next_after_scene_id"] is None
    cursor = first["page"]["next_cursor"]
    second = client.get(URL, params={"sort": "recent", "limit": 2, "cursor": cursor}).json()
    assert [s["scene_id"] for s in second["items"]] == ["scene:alpha"]
    assert second["page"]["has_more"] is False and second["page"]["next_cursor"] is None

    other = client.get(URL, params={"sort": "recent", "limit": 2, "cursor": cursor, "q": "web"})
    assert other.status_code == 422 and other.json()["detail"]["code"] == "cursor_filter_mismatch"
    assert client.get(URL, params={"cursor": cursor}).status_code == 422
    assert (
        client.get(URL, params={"sort": "recent", "after_scene_id": "scene:a"}).status_code == 422
    )
    assert client.get(URL, params={"sort": "recent", "cursor": "v1.garbage"}).status_code == 422
    assert client.get(URL, params={"sort": "newest"}).status_code == 422


def test_search_never_crosses_tenants(client):
    assert "scene:secret" not in ids(client, q="secret") + ids(client, sort="recent")
