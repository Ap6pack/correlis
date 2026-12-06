"""Resending an observation is safe even when the collector leaves out ids and times."""

from __future__ import annotations

import copy
import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from correlis_api.app import create_app
from correlis_api.settings import Settings
from correlis_schema import Observation
from correlis_store import (
    CollectorRepository,
    ObservationRepository,
    apply_ingest_defaults,
    derive_evidence_id,
)
from correlis_store.models import Base, EvidenceRefRecord
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, func, select
from sqlalchemy.orm import Session, sessionmaker

ROOT = Path(__file__).parents[1]
PEPPER = "non-production-test-pepper-value-32-bytes"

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


@pytest.fixture
def env(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'retries.sqlite'}", future=True)
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, class_=Session, expire_on_commit=False, future=True)
    collectors = CollectorRepository(factory)
    collectors.create_collector(tenant_id="demo", collector_id="ids", name="IDS", source="my-ids")
    token = collectors.issue_credential("demo", "ids", name="t", pepper=PEPPER).token
    settings = Settings(
        scenario_dir=ROOT / "scenarios",
        alembic_config_path=ROOT / "alembic.ini",
        credential_pepper=PEPPER,
    )
    with TestClient(
        create_app(settings, engine=engine), headers={"Authorization": f"Bearer {token}"}
    ) as client:
        yield client, factory


def post(client, body):
    return client.post(
        "/api/v1/observations",
        content=json.dumps(body),
        headers={"Content-Type": "application/json"},
    )


def test_resending_without_ids_or_times_is_recognised(env):
    client, factory = env
    first = post(client, MINIMAL)
    assert first.status_code == 201, first.text
    observation_id = first.json()["observation_id"]
    assert observation_id.startswith("obs-")
    stored = ObservationRepository(factory).get("demo", observation_id)

    again = post(client, MINIMAL)
    assert again.status_code == 200 and again.json()["disposition"] == "existing"
    assert again.json()["observation_id"] == observation_id
    after = ObservationRepository(factory).get("demo", observation_id)
    assert after.ingest_time == stored.ingest_time, "the first receipt time is kept"
    assert after.evidence[0].id == derive_evidence_id(stored.evidence[0])
    assert after.evidence[0].collected_at == stored.evidence[0].collected_at

    different = copy.deepcopy(MINIMAL)
    different["event_time"] = "2026-07-18T15:05:00Z"
    other = post(client, different)
    assert other.status_code == 201 and other.json()["observation_id"] != observation_id


def test_explicit_values_are_still_compared_exactly(env):
    client, _ = env
    explicit = {**MINIMAL, "id": "my-ids-0001"}
    assert post(client, explicit).status_code == 201
    assert post(client, explicit).status_code == 200, (
        "an explicit id without times now retries safely"
    )
    changed = {**explicit, "severity": "low"}
    conflict = post(client, changed)
    assert conflict.status_code == 409
    assert conflict.json()["detail"]["code"] == "immutable_observation_conflict"

    timed = {**MINIMAL, "id": "my-ids-0002", "ingest_time": "2026-07-18T15:00:02Z"}
    assert post(client, timed).status_code == 201
    assert post(client, {**timed, "ingest_time": "2026-07-18T15:00:09Z"}).status_code == 409, (
        "a time the collector sends is part of the observation"
    )


def test_observations_sharing_evidence_reuse_one_evidence_record(env):
    client, factory = env
    second = copy.deepcopy(MINIMAL)
    second["activity"] = "reconnaissance_scan"
    assert post(client, MINIMAL).status_code == 201
    assert post(client, second).status_code == 201
    assert post(client, second).status_code == 200
    with factory() as s:
        assert s.scalar(select(func.count()).select_from(EvidenceRefRecord)) == 1


def test_batch_and_concurrent_resends(env):
    client, factory = env
    batch = client.post(
        "/api/v1/observations/batch",
        content=json.dumps({"observations": [MINIMAL, MINIMAL]}),
        headers={"Content-Type": "application/json"},
    ).json()
    assert [r["disposition"] for r in batch["results"]] == ["created", "existing"]
    assert batch["results"][0]["observation_id"] == batch["results"][1]["observation_id"]

    racing = copy.deepcopy(MINIMAL)
    racing["event_time"] = "2026-07-18T16:00:00Z"
    with ThreadPoolExecutor(max_workers=4) as pool:
        statuses = sorted(pool.map(lambda _: post(client, racing).status_code, range(4)))
    assert statuses.count(201) == 1 and statuses.count(200) == 3, statuses


def test_apply_ingest_defaults_is_deterministic_and_respects_provided_fields():
    parsed = Observation.model_validate(MINIMAL)
    a, defaulted = apply_ingest_defaults(parsed)
    b, _ = apply_ingest_defaults(Observation.model_validate(MINIMAL))
    assert a.id == b.id and a.evidence[0].id == b.evidence[0].id
    assert defaulted.ingest_time and defaulted.evidence_collected_at == frozenset({0})
    explicit = Observation.model_validate(
        {**MINIMAL, "id": "x-1", "ingest_time": "2026-07-18T15:00:02Z"}
    )
    kept, explicit_defaulted = apply_ingest_defaults(explicit)
    assert kept.id == "x-1" and not explicit_defaulted.ingest_time
