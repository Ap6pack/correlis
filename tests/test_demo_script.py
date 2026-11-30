from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from correlis_api.app import create_app
from correlis_api.settings import Settings
from correlis_store import create_session_factory
from fastapi.testclient import TestClient
from sqlalchemy import create_engine

ROOT = Path(__file__).parents[1]
PEPPER = "non-production-test-pepper-value-32-bytes"


def _load_demo():
    spec = importlib.util.spec_from_file_location("correlis_demo", ROOT / "scripts" / "demo.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def setup(tmp_path, monkeypatch):
    url = f"sqlite:///{tmp_path / 'demo.sqlite'}"
    monkeypatch.setenv("CORRELIS_DATABASE_URL", url)
    command.upgrade(Config(str(ROOT / "alembic.ini")), "head")
    engine = create_engine(url, future=True)
    settings = Settings(
        scenario_dir=ROOT / "scenarios",
        alembic_config_path=ROOT / "alembic.ini",
        credential_pepper=PEPPER,
        database_url=url,
        evidence_dir=tmp_path / "evidence",
    )
    with TestClient(create_app(settings, engine=engine)) as client:

        def transport(method, path, *, token=None, body=None, raw=None):
            headers = {"Authorization": f"Bearer {token}"} if token else {}
            if raw is not None:
                response = client.request(method, path, content=raw, headers=headers)
            else:
                response = client.request(method, path, json=body, headers=headers)
            return response.status_code, response.json()

        yield _load_demo(), transport, create_session_factory(engine), client
    engine.dispose()


def test_demo_builds_a_scene_and_is_rerunnable(setup):
    demo, transport, sf, client = setup
    logs: list[str] = []
    first = demo.run_demo(transport, sf, pepper=PEPPER, log=logs.append)
    assert first.ingested == {"created": 7, "existing": 0}
    assert first.scene["state"] == "confirmed"
    assert first.scene["review_summary"]["disputed"] is False
    assert len(first.lineage["relationships"]) == 4
    assert [t["to_state"] for t in first.lineage["state_transitions"]] == ["observed", "confirmed"]
    assert any("Ingesting 7 observations" in line for line in logs)
    assert first.evidence == {"created": 7, "existing": 0}
    operator = {"Authorization": f"Bearer {first.operator_token}"}
    evidence_id = "obs-003-exploit-evidence-0"
    download = client.get(f"/api/v1/tenants/demo/evidence/{evidence_id}/content", headers=operator)
    assert download.status_code == 200
    assert b'"obs-003-exploit"' in download.content

    me = client.get(
        "/api/v1/operators/me", headers={"Authorization": f"Bearer {first.operator_token}"}
    ).json()
    assert me["operator_id"] == "demo-analyst"
    assert me["tenants"] == [{"tenant_id": "demo", "role": "analyst"}]

    second = demo.run_demo(transport, sf, pepper=PEPPER, log=lambda _: None)
    assert second.ingested == {"created": 0, "existing": 7}
    assert second.evidence == {"created": 0, "existing": 7}
    assert second.scene["scene_id"] == first.scene["scene_id"]
    assert second.operator_token != first.operator_token


def test_demo_reports_an_unready_api(setup):
    demo, _, sf, _ = setup

    def not_ready(method, path, **_):
        return 503, {"status": "not_ready"}

    with pytest.raises(demo.DemoError, match="not ready"):
        demo.run_demo(not_ready, sf, pepper=PEPPER, log=lambda _: None)


def test_demo_main_requires_configuration(monkeypatch, capsys):
    demo = _load_demo()
    monkeypatch.delenv("CORRELIS_DATABASE_URL", raising=False)
    monkeypatch.delenv("CORRELIS_CREDENTIAL_PEPPER", raising=False)
    assert demo.main() == 2
    assert "CORRELIS_DATABASE_URL" in capsys.readouterr().err


def test_demo_tolerates_a_concurrently_running_worker(setup, monkeypatch):
    from correlis_store import ProjectorBusy
    from correlis_store import projection_worker as worker_module

    demo, transport, sf, _ = setup
    real = worker_module.ProjectionRunner.run_batch
    calls = {"n": 0}

    def sometimes_busy(self, *args, **kwargs):
        calls["n"] += 1
        if calls["n"] <= 3:
            raise ProjectorBusy("held by another worker")
        return real(self, *args, **kwargs)

    monkeypatch.setattr(worker_module.ProjectionRunner, "run_batch", sometimes_busy)
    result = demo.run_demo(transport, sf, pepper=PEPPER, log=lambda _: None)
    assert calls["n"] > 3
    assert result.scene["state"] == "confirmed"
