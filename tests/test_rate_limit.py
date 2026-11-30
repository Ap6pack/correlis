from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest
from correlis_api.app import create_app
from correlis_api.rate_limit import TokenBucketLimiter
from correlis_api.settings import Settings
from correlis_schema import EntityRef, EntityType, EvidenceRef, EvidenceType, Observation
from correlis_store import CollectorRepository, OperatorRepository
from correlis_store.models import Base
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

PEPPER = "non-production-test-pepper-value-32-bytes"
SCENARIOS = Path(__file__).parents[1] / "scenarios"
ALEMBIC_CONFIG = Path(__file__).parents[1] / "alembic.ini"


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


def test_token_bucket_burst_refill_and_retry_after():
    clock = Clock()
    limiter = TokenBucketLimiter(per_minute=60, burst=3, clock=clock)
    assert [limiter.check("a").allowed for _ in range(3)] == [True, True, True]
    denied = limiter.check("a")
    assert not denied.allowed and denied.retry_after_seconds == 1
    assert limiter.check("b").allowed, "keys have independent budgets"
    clock.now += 1.0
    assert limiter.check("a").allowed
    assert not limiter.check("a").allowed
    clock.now += 3600
    assert [limiter.check("a").allowed for _ in range(4)] == [True, True, True, False]

    slow = TokenBucketLimiter(per_minute=6, burst=1, clock=clock)
    assert slow.check("x").allowed
    assert slow.check("x").retry_after_seconds == 10


def test_token_bucket_evicts_least_recent_keys_and_validates():
    clock = Clock()
    limiter = TokenBucketLimiter(per_minute=60, burst=1, max_keys=2, clock=clock)
    limiter.check("a")
    limiter.check("b")
    limiter.check("c")
    assert limiter.check("a").allowed, "evicted key starts with a full bucket"
    assert not limiter.check("c").allowed
    for kwargs in ({"per_minute": 0, "burst": 1}, {"per_minute": 1, "burst": 0}):
        with pytest.raises(ValueError):
            TokenBucketLimiter(**kwargs)


def test_rate_limit_settings_from_env(monkeypatch):
    monkeypatch.setenv("CORRELIS_RATE_LIMIT_ENABLED", "off")
    monkeypatch.setenv("CORRELIS_OPERATOR_RATE_LIMIT_PER_MINUTE", "30")
    monkeypatch.setenv("CORRELIS_COLLECTOR_RATE_LIMIT_BURST", "5")
    settings = Settings.from_env()
    assert settings.rate_limit_enabled is False
    assert settings.operator_rate_limit_per_minute == 30
    assert settings.collector_rate_limit_burst == 5
    defaults = Settings()
    assert defaults.rate_limit_enabled is True
    assert (defaults.operator_rate_limit_per_minute, defaults.operator_rate_limit_burst) == (
        600,
        120,
    )
    with pytest.raises(ValueError, match="true or false"):
        Settings(rate_limit_enabled="maybe")
    with pytest.raises(ValueError, match="OPERATOR_RATE_LIMIT_BURST"):
        Settings(operator_rate_limit_burst=0)


def _observation(i: int) -> Observation:
    return Observation(
        id=f"obs-{i}",
        tenant_id="tenant-a",
        event_time=datetime(2026, 1, 1, 12, tzinfo=UTC),
        source="outrider",
        sensor_id="sensor",
        event_class="authentication",
        activity="login",
        subject=EntityRef(id="identity-1", type=EntityType.IDENTITY, label="alice"),
        evidence=[
            EvidenceRef(
                id=f"ev-{i}",
                type=EvidenceType.RAW_EVENT,
                source="outrider",
                locator=f"test://{i}",
                sha256="a" * 64,
                collected_at=datetime(2026, 1, 1, tzinfo=UTC),
            )
        ],
    )


@pytest.fixture
def make_client(tmp_path):
    clients = []

    def build(**overrides):
        engine = create_engine(f"sqlite:///{tmp_path / f'rl{len(clients)}.sqlite'}", future=True)
        Base.metadata.create_all(engine)
        sf = sessionmaker(bind=engine, class_=Session, expire_on_commit=False, future=True)
        operators = OperatorRepository(sf)
        tokens = {}
        for operator_id in ("op-1", "op-2"):
            operators.create_operator(operator_id=operator_id, display_name=operator_id)
            tokens[operator_id] = operators.issue_credential(
                operator_id, name="t", pepper=PEPPER
            ).token
        tokens["op-1-second"] = operators.issue_credential("op-1", name="t2", pepper=PEPPER).token
        collectors = CollectorRepository(sf)
        collectors.create_collector(
            tenant_id="tenant-a", collector_id="c-1", name="c", source="outrider"
        )
        tokens["collector"] = collectors.issue_credential(
            "tenant-a", "c-1", name="t", pepper=PEPPER
        ).token
        values = {
            "scenario_dir": SCENARIOS,
            "alembic_config_path": ALEMBIC_CONFIG,
            "credential_pepper": PEPPER,
            "operator_rate_limit_per_minute": 1,
            "operator_rate_limit_burst": 3,
            "collector_rate_limit_per_minute": 1,
            "collector_rate_limit_burst": 2,
        }
        values.update(overrides)
        client = TestClient(create_app(Settings(**values), engine=engine))
        client.__enter__()
        clients.append(client)
        return client, tokens

    yield build
    for client in clients:
        client.__exit__(None, None, None)


def _auth(token):
    return {"Authorization": f"Bearer {token}"}


def test_operator_requests_are_limited_per_principal(make_client):
    client, tokens = make_client()
    statuses = [
        client.get("/api/v1/operators/me", headers=_auth(tokens["op-1"])).status_code
        for _ in range(3)
    ]
    assert statuses == [200, 200, 200]
    limited = client.get("/api/v1/operators/me", headers=_auth(tokens["op-1"]))
    assert limited.status_code == 429
    assert limited.headers["Retry-After"] == "60"
    assert limited.json()["detail"]["code"] == "rate_limited"
    second_token = client.get("/api/v1/operators/me", headers=_auth(tokens["op-1-second"]))
    assert second_token.status_code == 429, "extra credentials do not add budget"
    assert client.get("/api/v1/operators/me", headers=_auth(tokens["op-2"])).status_code == 200
    tenant_route = client.get(
        "/api/v1/tenants/tenant-a/attack-scene-projections/1/scenes",
        headers=_auth(tokens["op-1"]),
    )
    assert tenant_route.status_code == 429
    for _ in range(5):
        assert client.get("/api/v1/operators/me").status_code == 401


def test_collector_ingestion_and_stream_are_limited(make_client):
    client, tokens = make_client()
    headers = {**_auth(tokens["collector"]), "Content-Type": "application/json"}
    results = [
        client.post(
            "/api/v1/observations", content=_observation(i).model_dump_json(), headers=headers
        ).status_code
        for i in range(3)
    ]
    assert results == [201, 201, 429]
    me = client.get("/api/v1/collectors/me", headers=_auth(tokens["collector"]))
    assert me.status_code == 429 and "Retry-After" in me.headers
    stream = client.get("/api/v1/streams/observations", headers=_auth(tokens["collector"]))
    assert stream.status_code == 429
    assert client.get("/api/v1/operators/me", headers=_auth(tokens["op-1"])).status_code == 200


def test_rate_limiting_can_be_disabled(make_client):
    client, tokens = make_client(rate_limit_enabled=False)
    statuses = {
        client.get("/api/v1/operators/me", headers=_auth(tokens["op-1"])).status_code
        for _ in range(10)
    }
    assert statuses == {200}
