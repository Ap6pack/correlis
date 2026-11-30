from __future__ import annotations

import json
from pathlib import Path

import pytest
from correlis_api.app import create_app
from correlis_api.scenarios import ScenarioRepository
from correlis_api.settings import Settings
from correlis_schema import EventClass, IncidentState, OperationalActionType
from correlis_store import (
    AttackSceneActionRecorder,
    AttackSceneRepository,
    IdempotencyKeyReused,
    ObservationRepository,
    OperatorRepository,
    OperatorRole,
    OperatorTenantContext,
    RelationshipActionNotAllowed,
    RelationshipActionNotApplicable,
    RelationshipActionRecorder,
    RelationshipNotFound,
    RelationshipRepository,
    RelationshipReviewStatus,
    create_session_factory,
    get_relationship_review,
    list_relationship_actions,
)
from correlis_store.models import Base
from fastapi.testclient import TestClient
from sqlalchemy import create_engine

from services.api.src.correlis_api import admin

SCENARIOS = Path(__file__).parents[1] / "scenarios"
ALEMBIC_CONFIG = Path(__file__).parents[1] / "alembic.ini"
PEPPER = "non-production-test-pepper-value-32-bytes"
CTX = OperatorTenantContext("op-1", "cred-1", "demo", OperatorRole.ANALYST)


class _Handle:
    def dispose(self):
        pass


def _cli(*args: str) -> None:
    assert admin.main(list(args)) == 0


def _run_all() -> None:
    for projector in (
        "entity-projection",
        "relationship-projection",
        "correlation-projection",
        "attack-scene-projection",
    ):
        _cli(projector, "run", "--version", "1", "--limit", "100")


@pytest.fixture
def pipeline(tmp_path, monkeypatch, capsys):
    engine = create_engine(f"sqlite:///{tmp_path / 'rel.sqlite'}", future=True)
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
        "--policy-version",
        "1",
    )
    _run_all()
    capsys.readouterr()
    rels = RelationshipRepository(sf).list_relationships("1", "demo", limit=100).items
    observed = next(r for r in rels if r.relationship_type == "has_vulnerability")
    exploited = next(r for r in rels if r.relationship_type == "exploited")
    assert str(observed.provenance) == "observed"
    assert str(exploited.provenance) == "deterministic"
    return {
        "engine": engine,
        "sf": sf,
        "observed": observed.relationship_id,
        "exploited": exploited.relationship_id,
    }


def _record(sf, rel_id, action_type, reason="Validated in EDR", **kwargs):
    return RelationshipActionRecorder(sf).record(
        CTX,
        operator_display_name="Ada Analyst",
        relationship_projection_version="1",
        relationship_id=rel_id,
        action_type=action_type,
        reason=reason,
        **kwargs,
    )


def _status(sf, rel_id):
    return get_relationship_review(sf, tenant_id="demo", relationship_id=rel_id).status


def test_review_lifecycle_is_effective_immediately(pipeline):
    sf, rel = pipeline["sf"], pipeline["exploited"]
    assert _status(sf, rel) == RelationshipReviewStatus.UNREVIEWED

    confirmed = _record(sf, rel, OperationalActionType.CONFIRM_RELATIONSHIP)
    assert confirmed.review_status == RelationshipReviewStatus.UNREVIEWED
    assert confirmed.expected_review_status == RelationshipReviewStatus.CONFIRMED
    assert _status(sf, rel) == RelationshipReviewStatus.CONFIRMED
    stored = ObservationRepository(sf).get("demo", confirmed.observation.id)
    assert stored.event_class == EventClass.ANALYST_ACTION
    assert stored.attributes["target"] == {"type": "relationship", "id": rel}
    action_attrs = stored.attributes["action_attributes"]
    assert action_attrs["relationship_type"] == "exploited"
    assert action_attrs["relationship_provenance"] == "deterministic"
    assert action_attrs["relationship_rule_id"] == "COR-SEQ-001"

    with pytest.raises(RelationshipActionNotApplicable) as exc:
        _record(sf, rel, OperationalActionType.CONFIRM_RELATIONSHIP)
    assert exc.value.current_status == RelationshipReviewStatus.CONFIRMED

    _record(sf, rel, OperationalActionType.REJECT_RELATIONSHIP, reason="False positive")
    assert _status(sf, rel) == RelationshipReviewStatus.REJECTED
    _record(sf, rel, OperationalActionType.SUPPRESS_RELATIONSHIP, reason="Known scanner")
    review = get_relationship_review(sf, tenant_id="demo", relationship_id=rel)
    assert review.status == RelationshipReviewStatus.SUPPRESSED
    assert review.action.reason == "Known scanner"

    page = list_relationship_actions(sf, tenant_id="demo", relationship_id=rel)
    assert [a.type for a in page.items] == [
        OperationalActionType.CONFIRM_RELATIONSHIP,
        OperationalActionType.REJECT_RELATIONSHIP,
        OperationalActionType.SUPPRESS_RELATIONSHIP,
    ]
    assert _status(sf, pipeline["observed"]) == RelationshipReviewStatus.UNREVIEWED


def test_reviews_survive_reprojection_and_do_not_change_scenes(pipeline, capsys):
    sf, rel = pipeline["sf"], pipeline["exploited"]
    _record(sf, rel, OperationalActionType.REJECT_RELATIONSHIP, reason="Pen test")
    _run_all()
    capsys.readouterr()
    assert _status(sf, rel) == RelationshipReviewStatus.REJECTED
    (scene,) = AttackSceneRepository(sf).list_scenes(projection_version="1", tenant_id="demo")
    assert scene.state == IncidentState.CONFIRMED, "reviews do not alter scenes yet"


def test_validation_and_idempotency(pipeline):
    sf, rel = pipeline["sf"], pipeline["observed"]
    with pytest.raises(RelationshipNotFound):
        _record(sf, "0" * 32, OperationalActionType.CONFIRM_RELATIONSHIP)
    with pytest.raises(RelationshipNotFound):
        RelationshipActionRecorder(sf).record(
            CTX,
            operator_display_name="Ada",
            relationship_projection_version="9",
            relationship_id=rel,
            action_type=OperationalActionType.CONFIRM_RELATIONSHIP,
            reason="x",
        )
    with pytest.raises(RelationshipActionNotAllowed):
        _record(sf, rel, OperationalActionType.MARK_CONTAINED)

    first = _record(sf, rel, OperationalActionType.CONFIRM_RELATIONSHIP, idempotency_key="k")
    again = _record(sf, rel, OperationalActionType.CONFIRM_RELATIONSHIP, idempotency_key="k")
    assert again.replayed and again.action.id == first.action.id
    assert again.review_status == RelationshipReviewStatus.UNREVIEWED
    with pytest.raises(IdempotencyKeyReused):
        _record(sf, rel, OperationalActionType.REJECT_RELATIONSHIP, idempotency_key="k")

    (scene,) = AttackSceneRepository(sf).list_scenes(projection_version="1", tenant_id="demo")
    with pytest.raises(IdempotencyKeyReused):
        AttackSceneActionRecorder(sf).record(
            CTX,
            operator_display_name="Ada",
            projection_version="1",
            scene_id=scene.scene_id,
            action_type=OperationalActionType.ASSIGN_OWNER,
            reason="x",
            idempotency_key="k",
        )


def test_forged_review_observations_are_ignored(pipeline):
    sf, rel = pipeline["sf"], pipeline["observed"]
    recorded = _record(sf, rel, OperationalActionType.CONFIRM_RELATIONSHIP)
    forged = recorded.observation.model_copy(
        update={
            "id": "forged-review",
            "source": "outrider",
            "attributes": {
                **recorded.observation.attributes,
                "action_type": "reject_relationship",
            },
        }
    )
    ObservationRepository(sf).put(forged)
    assert _status(sf, rel) == RelationshipReviewStatus.CONFIRMED


@pytest.fixture
def api(pipeline):
    sf = pipeline["sf"]
    operators = OperatorRepository(sf)
    tokens = {}
    for operator_id, role in (("viewer", OperatorRole.VIEWER), ("analyst", OperatorRole.ANALYST)):
        operators.create_operator(operator_id=operator_id, display_name=operator_id.title())
        operators.grant_tenant_role(operator_id, "demo", role, granted_by="test")
        tokens[operator_id] = {
            "Authorization": "Bearer "
            + operators.issue_credential(operator_id, name="t", pepper=PEPPER).token
        }
    settings = Settings(
        scenario_dir=SCENARIOS,
        alembic_config_path=ALEMBIC_CONFIG,
        credential_pepper=PEPPER,
        query_default_page_size=2,
    )
    with TestClient(create_app(settings, engine=pipeline["engine"])) as client:
        yield client, tokens, pipeline


def _url(rel, version="1", tenant="demo"):
    return (
        f"/api/v1/tenants/{tenant}/relationship-projections/{version}/relationships/{rel}/actions"
    )


def test_relationship_action_api(api):
    client, tokens, pipeline = api
    rel = pipeline["exploited"]
    analyst = tokens["analyst"]

    viewer_post = client.post(
        _url(rel), json={"type": "confirm_relationship", "reason": "x"}, headers=tokens["viewer"]
    )
    assert viewer_post.status_code == 404

    created = client.post(
        _url(rel),
        json={"type": "confirm_relationship", "reason": "Seen in EDR", "details": {"case": "7"}},
        headers={**analyst, "Idempotency-Key": "c1"},
    )
    assert created.status_code == 202
    body = created.json()
    assert (body["review_status"], body["expected_review_status"], body["replayed"]) == (
        "unreviewed",
        "confirmed",
        False,
    )
    replay = client.post(
        _url(rel),
        json={"type": "confirm_relationship", "reason": "Seen in EDR", "details": {"case": "7"}},
        headers={**analyst, "Idempotency-Key": "c1"},
    )
    assert replay.status_code == 200 and replay.json()["action"] == body["action"]

    again = client.post(
        _url(rel), json={"type": "confirm_relationship", "reason": "x"}, headers=analyst
    )
    assert again.status_code == 409
    assert again.json()["detail"] == {
        "code": "relationship_action_not_applicable",
        "message": "relationship is already confirmed",
        "review_status": "confirmed",
    }
    for i in range(2):
        kind = "reject_relationship" if i == 0 else "suppress_relationship"
        assert (
            client.post(
                _url(rel), json={"type": kind, "reason": f"r{i}"}, headers=analyst
            ).status_code
            == 202
        )

    bad_type = client.post(_url(rel), json={"type": "close_scene", "reason": "x"}, headers=analyst)
    assert bad_type.status_code == 422
    assert bad_type.json()["detail"]["allowed"] == [
        "confirm_relationship",
        "reject_relationship",
        "suppress_relationship",
    ]
    assert (
        client.post(
            _url("0" * 32), json={"type": "confirm_relationship", "reason": "x"}, headers=analyst
        ).status_code
        == 404
    )
    assert (
        client.post(
            _url("not-hex!"), json={"type": "confirm_relationship", "reason": "x"}, headers=analyst
        ).status_code
        == 422
    )
    other_tenant = client.post(
        _url(rel, tenant="other"),
        json={"type": "confirm_relationship", "reason": "x"},
        headers=analyst,
    )
    assert other_tenant.status_code == 404

    history = client.get(_url(rel), headers=tokens["viewer"])
    assert history.status_code == 200
    h = history.json()
    assert h["review"]["status"] == "suppressed"
    assert h["review"]["operator_id"] == "analyst"
    assert [i["type"] for i in h["items"]] == ["confirm_relationship", "reject_relationship"]
    assert h["items"][0]["details"] == {"case": "7"}
    assert h["items"][0]["actor"]["role"] == "analyst"
    assert h["items"][0]["recorded_in_projection_version"] == "1"
    assert "cred" not in history.text and "ingest_sequence" not in history.text
    nxt = client.get(
        _url(rel), params={"cursor": h["page"]["next_cursor"]}, headers=tokens["viewer"]
    ).json()
    assert [i["type"] for i in nxt["items"]] == ["suppress_relationship"]
    assert nxt["page"]["has_more"] is False
    cross = client.get(
        _url(pipeline["observed"]),
        params={"cursor": h["page"]["next_cursor"]},
        headers=tokens["viewer"],
    )
    assert cross.status_code == 422

    untouched = client.get(_url(pipeline["observed"]), headers=tokens["viewer"]).json()
    assert untouched["review"] == {
        "status": "unreviewed",
        "action_id": None,
        "reviewed_at": None,
        "operator_id": None,
    }
    assert untouched["items"] == []
    assert client.get(_url(rel, version="9"), headers=tokens["viewer"]).status_code == 404


def _scene_url(suffix=""):
    return "/api/v1/tenants/demo/attack-scene-projections/1/scenes" + suffix


def test_scene_review_summaries_annotate_without_changing_scenes(api, capsys):
    from correlis_store import (
        get_scene_review_summaries,
        scene_root_relationship_id,
    )

    client, tokens, pipeline = api
    sf, root = pipeline["sf"], pipeline["exploited"]
    viewer = tokens["viewer"]
    (scene,) = AttackSceneRepository(sf).list_scenes(projection_version="1", tenant_id="demo")
    assert scene_root_relationship_id(scene.scene_id) == root

    before = client.get(_scene_url(), headers=viewer).json()["items"][0]["review_summary"]
    members = before["relationship_count"]
    assert members >= 3
    assert before == {
        "disputed": False,
        "root_relationship_id": root,
        "root_review_status": "unreviewed",
        "root_disputed": False,
        "relationship_count": members,
        "confirmed": 0,
        "rejected": 0,
        "suppressed": 0,
        "unreviewed": members,
    }

    _record(sf, root, OperationalActionType.REJECT_RELATIONSHIP, reason="Authorized pen test")
    _record(sf, pipeline["observed"], OperationalActionType.CONFIRM_RELATIONSHIP)
    _run_all()
    capsys.readouterr()

    listed = client.get(_scene_url(), headers=viewer).json()["items"][0]
    assert listed["state"] == "confirmed", "annotations never change scene state"
    summary = listed["review_summary"]
    assert summary["disputed"] is True and summary["root_disputed"] is True
    assert summary["root_review_status"] == "rejected"
    assert (summary["rejected"], summary["confirmed"], summary["unreviewed"]) == (
        1,
        1,
        members - 2,
    )
    detail = client.get(_scene_url(f"/{scene.scene_id}"), headers=viewer).json()["scene"]
    assert detail["review_summary"] == summary

    lineage = client.get(_scene_url(f"/{scene.scene_id}/lineage"), headers=viewer).json()
    assert lineage["scene"]["review_summary"] == summary
    statuses = {r["relationship_id"]: r["review"]["status"] for r in lineage["relationships"]}
    assert statuses[root] == "rejected"
    assert statuses[pipeline["observed"]] == "confirmed"
    assert len(statuses) == members
    assert "ingest_sequence" not in json.dumps(lineage)

    other = get_scene_review_summaries(
        sf, projection_version="9", tenant_id="demo", scene_ids=[scene.scene_id]
    )[scene.scene_id]
    assert other.relationship_count == 0 and other.root_review_status is None
    assert (
        get_scene_review_summaries(sf, projection_version="1", tenant_id="demo", scene_ids=[]) == {}
    )


def test_summarize_scene_reviews_unit():
    from correlis_store import RelationshipReview, summarize_scene_reviews

    def review(status):
        return RelationshipReview(status, None)

    reviews = {
        "a": review(RelationshipReviewStatus.SUPPRESSED),
        "b": review(RelationshipReviewStatus.UNREVIEWED),
    }
    s = summarize_scene_reviews("scene:a", ["a", "b", "a"], reviews)
    assert (s.relationship_count, s.suppressed, s.unreviewed) == (2, 1, 1)
    assert s.disputed and s.root_disputed and s.root_relationship_id == "a"
    no_root = summarize_scene_reviews("scene:zzz", ["b"], reviews)
    assert no_root.root_relationship_id is None and not no_root.disputed
    assert summarize_scene_reviews("other-format", [], {}).root_review_status is None


def test_scene_lineage_includes_graph_fields(api):
    from correlis_store import EntityRepository

    client, tokens, pipeline = api
    sf = pipeline["sf"]
    (scene,) = AttackSceneRepository(sf).list_scenes(projection_version="1", tenant_id="demo")
    lineage = client.get(_scene_url(f"/{scene.scene_id}/lineage"), headers=tokens["viewer"]).json()
    entity_ids = {e["entity_id"] for e in lineage["entities"]}
    assert all(e["entity_type"] and e["label"] for e in lineage["entities"])
    for edge in lineage["relationships"]:
        assert edge["relationship_type"] and edge["provenance"]
        assert {edge["source_entity_id"], edge["target_entity_id"]} <= entity_ids
    exploited = next(e for e in lineage["relationships"] if e["relationship_type"] == "exploited")
    assert (exploited["provenance"], exploited["rule_id"]) == ("deterministic", "COR-SEQ-001")
    assert "ingest_sequence" not in json.dumps(lineage)

    rels = RelationshipRepository(sf)
    assert rels.get_relationships("1", "demo", []) == {}
    assert rels.get_relationships("1", "demo", ["f" * 32]) == {}
    assert set(rels.get_relationships("1", "other", [pipeline["exploited"]])) == set()
    assert EntityRepository(sf).get_entities("9", "demo", entity_ids) == {}
