from __future__ import annotations

import importlib.util
import json
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from correlis_api.app import create_app
from correlis_api.operator_events import OperatorEventRuntime
from correlis_api.settings import Settings
from correlis_store import (
    ActionChange,
    ActionChangePage,
    OperatorRepository,
    OperatorRole,
    SceneChange,
    SceneChangeTracker,
    TenantChangeFeed,
    create_session_factory,
)
from fastapi.testclient import TestClient
from sqlalchemy import create_engine

ROOT = Path(__file__).parents[1]
PEPPER = "non-production-test-pepper-value-32-bytes"
T0 = datetime(2026, 7, 18, 14, 0, tzinfo=UTC)


def scene(scene_id: str, seconds: int, state: str = "observed") -> SceneChange:
    return SceneChange("1", scene_id, state, T0 + timedelta(seconds=seconds))


def test_scene_tracker_deduplicates_across_the_overlap_window():
    tracker = SceneChangeTracker(overlap=timedelta(seconds=30), watermark=T0)
    tracker.prime([scene("a", 0)])
    assert tracker.since == T0 - timedelta(seconds=30)
    assert tracker.accept([scene("a", 0)]) == [], "primed rows are not re-announced"
    assert tracker.accept([scene("a", 0), scene("b", 5)]) == [scene("b", 5)]
    assert tracker.watermark == T0 + timedelta(seconds=5)
    # A late commit with an older timestamp inside the window is still seen once.
    assert tracker.accept([scene("c", -10), scene("b", 5)]) == [scene("c", -10)]
    assert tracker.accept([scene("a", 20)]) == [scene("a", 20)], "a newer update is a change"
    tracker.accept([scene("z", 120)])
    assert tracker.since > T0 + timedelta(seconds=20), "older rows fall out of the reread window"
    assert tracker.accept([scene("z", 120)]) == []


class Request:
    def __init__(self):
        self.disconnected = False

    async def is_disconnected(self):
        return self.disconnected


class FakeFeed:
    def __init__(self):
        self.position = 5
        self.pages: list[ActionChangePage] = []
        self.scene_rows: list[list[SceneChange]] = []
        self.fail = False

    def ingest_position(self, tenant_id):
        return self.position

    def latest_scene_update(self, tenant_id):
        return T0

    def actions_after(self, tenant_id, after, *, limit):
        if self.fail:
            raise RuntimeError("database down")
        self.seen_after = after
        return self.pages.pop(0) if self.pages else ActionChangePage([], after, False)

    def scenes_updated_since(self, tenant_id, since, *, limit):
        return self.scene_rows.pop(0) if self.scene_rows else []


async def run_sync(func, *args):
    return func(*args)


def parse(chunks: list[bytes]) -> list[tuple[str, dict]]:
    events = []
    for chunk in chunks:
        text = chunk.decode()
        if text.startswith(":"):
            events.append(("comment", {}))
            continue
        lines = dict(line.split(": ", 1) for line in text.strip().splitlines())
        events.append((lines["event"], json.loads(lines["data"])))
    return events


async def collect(runtime, request, limit=20):
    chunks = []
    async for chunk in runtime.events(request=request, tenant_id="demo", request_id="rid"):
        chunks.append(chunk)
        if len(chunks) >= limit:
            break
    return parse(chunks)


def make_runtime(feed, *, clock, active=lambda: True, lifetime=1000.0, heartbeat=15.0):
    async def sleep(seconds):
        clock[0] += seconds

    return OperatorEventRuntime(
        feed=feed,
        access_active=active,
        poll_seconds=2.0,
        heartbeat_seconds=heartbeat,
        auth_recheck_seconds=30.0,
        lifetime_seconds=lifetime,
        monotonic_clock=lambda: clock[0],
        sleep=sleep,
        run_sync=run_sync,
    )


@pytest.mark.asyncio
async def test_runtime_emits_invalidations_and_closes_at_lifetime():
    feed = FakeFeed()
    feed.scene_rows = [[scene("old", -5)], [scene("old", -5), scene("s1", 3, "confirmed")]]
    feed.pages = [
        ActionChangePage([ActionChange("relationship", "r1", "reject_relationship")], 9, False),
        ActionChangePage([], 9, False),
    ]
    clock = [0.0]
    events = await collect(make_runtime(feed, clock=clock, lifetime=10.0, heartbeat=5.0), Request())
    names = [name for name, _ in events]
    assert names[0] == "ready" and events[0][1] == {"request_id": "rid", "tenant_id": "demo"}
    assert (
        "actions_recorded",
        {
            "actions": [
                {
                    "target_type": "relationship",
                    "target_id": "r1",
                    "action_type": "reject_relationship",
                }
            ]
        },
    ) in events
    assert (
        "scenes_changed",
        {"scenes": [{"projection_version": "1", "scene_id": "s1", "state": "confirmed"}]},
    ) in events
    assert all(e[1].get("scenes", [{}])[0].get("scene_id") != "old" for e in events), "primed"
    assert "comment" in names, "heartbeat when quiet"
    assert events[-1][0] == "stream_closed"
    assert events[-1][1]["code"] == "stream_lifetime_reached"
    assert feed.seen_after == 9, "the cursor advanced to the returned position"


@pytest.mark.asyncio
async def test_runtime_resyncs_and_stops_on_lost_access_or_errors():
    feed = FakeFeed()
    feed.pages = [ActionChangePage([], 50, True)]
    clock = [0.0]
    answers = [False]
    events = await collect(
        make_runtime(feed, clock=clock, active=lambda: answers.pop(0)), Request()
    )
    events = [e for e in events if e[0] != "comment"]
    assert [n for n, _ in events] == ["ready", "resync", "stream_closed"]
    assert events[2][1]["code"] == "operator_access_inactive"

    failing = FakeFeed()
    failing.fail = True
    events = await collect(make_runtime(failing, clock=[0.0]), Request())
    assert [n for n, _ in events] == ["ready", "stream_error"]
    assert events[1][1]["code"] == "operator_stream_unavailable"

    request = Request()
    request.disconnected = True
    assert [n for n, _ in await collect(make_runtime(FakeFeed(), clock=[0.0]), request)] == [
        "ready"
    ]


def _load_demo():
    spec = importlib.util.spec_from_file_location(
        "correlis_demo_events", ROOT / "scripts" / "demo.py"
    )
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def demo_env(tmp_path, monkeypatch):
    url = f"sqlite:///{tmp_path / 'events.sqlite'}"
    monkeypatch.setenv("CORRELIS_DATABASE_URL", url)
    command.upgrade(Config(str(ROOT / "alembic.ini")), "head")
    engine = create_engine(url, future=True)
    settings = Settings(
        scenario_dir=ROOT / "scenarios",
        alembic_config_path=ROOT / "alembic.ini",
        credential_pepper=PEPPER,
        database_url=url,
        operator_stream_max_connections=2,
        operator_stream_max_connections_per_operator=1,
        operator_stream_poll_seconds=0.25,
    )
    with TestClient(create_app(settings, engine=engine)) as client:

        def transport(method, path, *, token=None, body=None, raw=None):
            headers = {"Authorization": f"Bearer {token}"} if token else {}
            response = client.request(method, path, json=body, headers=headers)
            return response.status_code, response.json()

        sf = create_session_factory(engine)
        result = _load_demo().run_demo(transport, sf, pepper=PEPPER, log=lambda _: None)
        yield client, sf, result
    engine.dispose()


def test_feed_reports_demo_scenes_and_recorded_actions(demo_env):
    client, sf, result = demo_env
    feed = TenantChangeFeed(sf)
    scene_id = result.scene["scene_id"]
    rows = feed.scenes_updated_since("demo", T0 - timedelta(days=3650), limit=10)
    assert [(r.projection_version, r.scene_id, r.state) for r in rows] == [
        ("1", scene_id, "confirmed")
    ]
    assert feed.latest_scene_update("demo") == rows[0].updated_at
    assert feed.scenes_updated_since("other", T0 - timedelta(days=3650), limit=10) == []

    before = feed.ingest_position("demo")
    assert feed.actions_after("demo", before, limit=10) == ActionChangePage([], before, False)
    headers = {"Authorization": f"Bearer {result.operator_token}"}
    base = "/api/v1/tenants/demo/attack-scene-projections/1/scenes"
    response = client.post(
        f"{base}/{scene_id}/actions",
        json={"type": "request_evidence", "reason": "need pcap"},
        headers={**headers, "Idempotency-Key": "k-1"},
    )
    assert response.status_code in (200, 201, 202), response.text
    rel = result.lineage["relationships"][0]["relationship_id"]
    response = client.post(
        f"/api/v1/tenants/demo/relationship-projections/1/relationships/{rel}/actions",
        json={"type": "suppress_relationship", "reason": "known scanner"},
        headers={**headers, "Idempotency-Key": "k-2"},
    )
    assert response.status_code in (200, 201, 202), response.text
    page = feed.actions_after("demo", before, limit=10)
    assert page.actions == [
        ActionChange("attack_scene", scene_id, "request_evidence"),
        ActionChange("relationship", rel, "suppress_relationship"),
    ]
    assert page.position == before + 2 and not page.truncated
    assert feed.actions_after("demo", before, limit=1).truncated
    assert feed.actions_after("demo", page.position, limit=10).actions == []


def test_event_stream_http_contract(demo_env):
    client, sf, result = demo_env
    client.app.state.operator_stream_lifetime_seconds = 0.5
    headers = {"Authorization": f"Bearer {result.operator_token}"}
    url = "/api/v1/tenants/demo/events"
    assert client.get(url).status_code == 401
    assert client.get("/api/v1/tenants/other/events", headers=headers).status_code == 404

    with client.stream("GET", url, headers=headers) as response:
        assert response.status_code == 200
        assert response.headers["content-type"].startswith("text/event-stream")
        assert response.headers["cache-control"] == "no-cache, no-transform"
        body = "".join(response.iter_text())
    assert body.startswith("event: ready\nretry: 3000\n")
    assert "event: stream_closed" in body and "stream_lifetime_reached" in body

    async def hold():
        return await client.app.state.operator_event_limiter.try_acquire(
            tenant_id="*", collector_id="operator:demo-analyst"
        )

    lease = client.portal.call(hold)
    busy = client.get(url, headers=headers)
    assert busy.status_code == 429 and busy.headers["retry-after"] == "10"
    client.portal.call(lease.release)
    snapshot = client.portal.call(client.app.state.operator_event_limiter.snapshot)
    assert snapshot.total == 0, "leases are released after the stream ends"


def test_viewer_grant_is_enough_and_revocation_is_detected(demo_env):
    from correlis_store import AuthenticatedOperatorPrincipal, is_operator_tenant_access_active

    client, sf, result = demo_env
    operators = OperatorRepository(sf)
    operators.create_operator(operator_id="vic", display_name="Vic")
    operators.grant_tenant_role("vic", "demo", OperatorRole.VIEWER, granted_by="t")
    issued = operators.issue_credential("vic", name="t", pepper=PEPPER)
    principal = AuthenticatedOperatorPrincipal("vic", "Vic", issued.credential.credential_id)
    with sf() as s:
        assert is_operator_tenant_access_active(
            s, principal, "demo", OperatorRole.VIEWER, browser_session=False
        )
        assert not is_operator_tenant_access_active(
            s, principal, "demo", OperatorRole.ANALYST, browser_session=False
        )
        assert not is_operator_tenant_access_active(
            s, principal, "demo", OperatorRole.VIEWER, browser_session=True
        ), "an API credential is not a browser session"
    operators.revoke_tenant_grant("vic", "demo")
    with sf() as s:
        assert not is_operator_tenant_access_active(
            s, principal, "demo", OperatorRole.VIEWER, browser_session=False
        )
