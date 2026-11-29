from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import quote

import pytest
from correlis_api.app import create_app
from correlis_api.scenarios import ScenarioRepository
from correlis_api.settings import Settings
from correlis_schema import OperationalActionType
from correlis_store import (
    CollectorRepository,
    EntityRepository,
    ObservationRepository,
    OperatorRepository,
    OperatorRole,
    OperatorTenantContext,
    RelationshipActionRecorder,
    RelationshipRepository,
    RelationshipReviewStatus,
    create_session_factory,
    get_relationship_reviews,
)
from correlis_store.models import Base
from fastapi.testclient import TestClient
from sqlalchemy import create_engine

from services.api.src.correlis_api import admin

SCENARIOS = Path(__file__).parents[1] / "scenarios"
ALEMBIC_CONFIG = Path(__file__).parents[1] / "alembic.ini"
PEPPER = "non-production-test-pepper-value-32-bytes"


class _Handle:
    def dispose(self):
        pass


def _cli(*args: str) -> None:
    assert admin.main(list(args)) == 0


@pytest.fixture
def env(tmp_path, monkeypatch, capsys):
    engine = create_engine(f"sqlite:///{tmp_path / 'graph.sqlite'}", future=True)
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
    for projector in ("entity-projection", "relationship-projection", "correlation-projection"):
        _cli(projector, "run", "--version", "1", "--limit", "100")
    capsys.readouterr()
    operators = OperatorRepository(sf)
    operators.create_operator(operator_id="viewer", display_name="Viewer")
    operators.grant_tenant_role("viewer", "demo", OperatorRole.VIEWER, granted_by="test")
    token = operators.issue_credential("viewer", name="t", pepper=PEPPER).token
    collectors = CollectorRepository(sf)
    collectors.create_collector(tenant_id="demo", collector_id="c", name="c", source="outrider")
    collector_token = collectors.issue_credential("demo", "c", name="t", pepper=PEPPER).token
    settings = Settings(
        scenario_dir=SCENARIOS,
        alembic_config_path=ALEMBIC_CONFIG,
        credential_pepper=PEPPER,
        query_default_page_size=2,
        query_max_page_size=50,
    )
    app = create_app(settings, engine=engine)
    with TestClient(app, headers={"Authorization": f"Bearer {token}"}) as client:
        yield client, sf, collector_token


ENT = "/api/v1/tenants/{t}/entity-projections/{v}/entities"
REL = "/api/v1/tenants/{t}/relationship-projections/{v}/relationships"


def _ent(suffix="", t="demo", v="1"):
    return ENT.format(t=t, v=v) + suffix


def _rel(suffix="", t="demo", v="1"):
    return REL.format(t=t, v=v) + suffix


def _no_sequences(payload) -> None:
    assert "ingest_sequence" not in json.dumps(payload)


def _all_pages(client, url, cursor_field, params=None):
    params = dict(params or {})
    items = []
    for _ in range(50):
        body = client.get(url, params=params).json()
        _no_sequences(body)
        items += body["items"]
        if not body["page"]["has_more"]:
            return items, body
        params[cursor_field.removeprefix("next_")] = body["page"][cursor_field]
    raise AssertionError("pagination did not terminate")


def test_entity_list_detail_and_lineage(env):
    client, sf, _ = env
    expected = [e.entity_id for e in EntityRepository(sf).list_entities("1", "demo").items]
    items, last = _all_pages(client, _ent(), "next_after_entity_id")
    assert [i["entity_id"] for i in items] == expected and len(expected) > 2
    assert last["page"]["limit"] == 2

    assets, _ = _all_pages(client, _ent(), "next_after_entity_id", {"entity_type": "asset"})
    assert assets and {i["entity_type"] for i in assets} == {"asset"}

    web = client.get(_ent("/" + quote("asset:web-01")))
    assert web.status_code == 200
    entity = web.json()["entity"]
    assert entity["entity_type"] == "asset"
    assert entity["attributes"]["ip"] == "198.51.100.20"
    _no_sequences(web.json())

    lineage = client.get(_ent("/asset:web-01/lineage")).json()
    _no_sequences(lineage)
    obs_ids = [o["observation_id"] for o in lineage["observations"]]
    assert len(obs_ids) == 2 and lineage["truncated"]["observations"] is True
    full = client.get(_ent("/asset:web-01/lineage"), params={"limit": 50}).json()
    assert "obs-001-exposure" in [o["observation_id"] for o in full["observations"]]
    assert full["truncated"] == {
        "limit": 50,
        "observations": False,
        "evidence": False,
        "identity_claims": False,
    }

    for path in ("/asset:missing", "/asset:missing/lineage"):
        assert client.get(_ent(path)).status_code == 404
    assert client.get(_ent("/asset:web-01", t="other")).status_code == 404
    assert client.get(_ent("/asset:web-01", v="9")).status_code == 404
    assert client.get(_ent(), params={"entity_type": "spaceship"}).status_code == 422


def test_relationship_list_detail_lineage_and_reviews(env):
    client, sf, _ = env
    rels = RelationshipRepository(sf).list_relationships("1", "demo", limit=100).items
    exploited = next(r for r in rels if str(r.relationship_type) == "exploited")
    has_vuln = next(r for r in rels if str(r.relationship_type) == "has_vulnerability")
    RelationshipActionRecorder(sf).record(
        OperatorTenantContext("op-1", "cred-1", "demo", OperatorRole.ANALYST),
        operator_display_name="Ada",
        relationship_projection_version="1",
        relationship_id=exploited.relationship_id,
        action_type=OperationalActionType.REJECT_RELATIONSHIP,
        reason="Authorized pen test",
    )

    items, _ = _all_pages(client, _rel(), "next_after_relationship_id")
    assert {i["relationship_id"] for i in items} == {r.relationship_id for r in rels}
    by_id = {i["relationship_id"]: i for i in items}
    assert by_id[exploited.relationship_id]["review"]["status"] == "rejected"
    assert by_id[exploited.relationship_id]["review"]["operator_id"] == "op-1"
    assert by_id[has_vuln.relationship_id]["review"] == {
        "status": "unreviewed",
        "action_id": None,
        "reviewed_at": None,
        "operator_id": None,
    }

    deterministic, _ = _all_pages(
        client, _rel(), "next_after_relationship_id", {"provenance": "deterministic"}
    )
    assert deterministic and {i["provenance"] for i in deterministic} == {"deterministic"}
    by_rule, _ = _all_pages(
        client, _rel(), "next_after_relationship_id", {"rule_id": "COR-SEQ-001"}
    )
    assert [i["relationship_id"] for i in by_rule] == [exploited.relationship_id]
    by_source, _ = _all_pages(
        client, _rel(), "next_after_relationship_id", {"source_entity_id": "asset:web-01"}
    )
    assert by_source and {i["source_entity_id"] for i in by_source} == {"asset:web-01"}

    detail = client.get(_rel(f"/{exploited.relationship_id}")).json()
    assert detail["relationship"]["rule_id"] == "COR-SEQ-001"
    assert detail["relationship"]["review"]["status"] == "rejected"
    _no_sequences(detail)

    lineage = client.get(_rel(f"/{exploited.relationship_id}/lineage"), params={"limit": 50})
    body = lineage.json()
    _no_sequences(body)
    (derivation,) = body["derivations"]
    assert derivation["rule_id"] == "COR-SEQ-001"
    assert has_vuln.relationship_id in derivation["support_relationship_ids"]
    assert {e["role"] for e in derivation["evidence"]} == {"trigger", "support"}
    assert body["observations"] and body["evidence"]
    assert client.get(_rel(f"/{has_vuln.relationship_id}/lineage")).json()["derivations"] == []

    assert client.get(_rel("/" + "0" * 32)).status_code == 404
    assert client.get(_rel(f"/{exploited.relationship_id}", t="other")).status_code == 404
    assert client.get(_rel(), params={"provenance": "bogus"}).status_code == 422
    assert client.get(_rel(), params={"after_relationship_id": "x y"}).status_code == 422


def test_graph_routes_reject_collector_tokens(env):
    client, _, collector_token = env
    headers = {"Authorization": f"Bearer {collector_token}"}
    assert client.get(_ent(), headers=headers).status_code == 401
    assert client.get(_rel(), headers=headers).status_code == 401


def test_bulk_review_lookup_matches_single_lookups(env):
    _, sf, _ = env
    rels = RelationshipRepository(sf).list_relationships("1", "demo", limit=100).items
    recorder = RelationshipActionRecorder(sf)
    ctx = OperatorTenantContext("op-1", "cred-1", "demo", OperatorRole.ANALYST)
    for r, kind in zip(
        rels,
        (
            OperationalActionType.CONFIRM_RELATIONSHIP,
            OperationalActionType.SUPPRESS_RELATIONSHIP,
        ),
        strict=False,
    ):
        recorder.record(
            ctx,
            operator_display_name="Ada",
            relationship_projection_version="1",
            relationship_id=r.relationship_id,
            action_type=kind,
            reason="x",
        )
    ids = [r.relationship_id for r in rels] + ["f" * 32]
    reviews = get_relationship_reviews(sf, tenant_id="demo", relationship_ids=ids)
    assert reviews[rels[0].relationship_id].status == RelationshipReviewStatus.CONFIRMED
    assert reviews[rels[1].relationship_id].status == RelationshipReviewStatus.SUPPRESSED
    assert reviews["f" * 32].status == RelationshipReviewStatus.UNREVIEWED
    assert get_relationship_reviews(sf, tenant_id="demo", relationship_ids=[]) == {}
