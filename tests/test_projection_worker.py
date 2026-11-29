from __future__ import annotations

import json
import threading
from pathlib import Path

import pytest
from correlis_api.scenarios import ScenarioRepository
from correlis_schema import IncidentState, OperationalActionType
from correlis_store import (
    AttackSceneActionRecorder,
    AttackSceneRepository,
    ObservationRepository,
    OperatorRole,
    OperatorTenantContext,
    ProjectionRepository,
    ProjectionWorker,
    ProjectorBusy,
    ProjectorConfigurationError,
    StepStatus,
    build_attack_scene_chain,
    create_session_factory,
)
from correlis_store import projection_worker as worker_module
from correlis_store.models import Base
from sqlalchemy import create_engine

from services.api.src.correlis_api import admin

SCENARIOS = Path(__file__).parents[1] / "scenarios"
NAMES = (
    "entity-projection",
    "relationship-projection",
    "correlation-projection",
    "attack-scene-projection",
)


class _Handle:
    def dispose(self):
        pass


def _cli(*args: str) -> None:
    assert admin.main(list(args)) == 0


def _register_scene_version(version: str) -> None:
    _cli(
        "attack-scene-projection",
        "register",
        "--version",
        version,
        "--entity-projection-version",
        "1",
        "--relationship-projection-version",
        "1",
        "--correlation-projection-version",
        "1",
    )


@pytest.fixture
def sf(tmp_path, monkeypatch, capsys):
    engine = create_engine(f"sqlite:///{tmp_path / 'worker.sqlite'}", future=True)
    Base.metadata.create_all(engine)
    factory = create_session_factory(engine)
    monkeypatch.setattr(admin, "_session_resources", lambda: (_Handle(), factory))
    for observation in ScenarioRepository(SCENARIOS).load("initial-access-demo"):
        ObservationRepository(factory).put(observation)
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
    _register_scene_version("1")
    capsys.readouterr()
    return factory


def _worker(sf, versions=("1",), **kwargs) -> ProjectionWorker:
    return ProjectionWorker.for_attack_scene_versions(sf, versions, idle_seconds=0, **kwargs)


def _scenes(sf, version="1"):
    return AttackSceneRepository(sf).list_scenes(projection_version=version, tenant_id="demo")


def _converge(worker, max_cycles=50):
    reports = []
    for _ in range(max_cycles):
        report = worker.run_cycle()
        reports.append(report)
        if report.idle and all(s.status == StepStatus.CAUGHT_UP for s in report.steps):
            return reports
    raise AssertionError("worker did not converge")


def test_chain_resolution_and_configuration_errors(sf):
    chain = build_attack_scene_chain(sf, "1")
    assert [(s.identity.name, s.identity.version) for s in chain] == [(n, "1") for n in NAMES]
    with pytest.raises(ProjectorConfigurationError, match="not registered"):
        build_attack_scene_chain(sf, "9")
    with pytest.raises(ValueError):
        ProjectionWorker(session_factory=sf, chains=[])
    with pytest.raises(ValueError):
        _worker(sf, batch_limit=0)


def test_worker_builds_scenes_from_nothing(sf):
    assert _scenes(sf) == ()
    reports = _converge(_worker(sf))
    (scene,) = _scenes(sf)
    assert scene.state == IncidentState.CONFIRMED
    assert sum(r.processed for r in reports) == 7 * 4
    assert reports[-1].idle


def test_downstream_never_runs_before_upstream_is_caught_up(sf):
    worker = _worker(sf, batch_limit=2)
    for report in _converge(worker):
        statuses = [s.status for s in report.steps]
        for i, status in enumerate(statuses[1:], start=1):
            if status not in (StepStatus.SKIPPED,):
                assert all(prev == StepStatus.CAUGHT_UP for prev in statuses[:i]), statuses
        assert [s.identity.name for s in report.steps] == list(NAMES)
    (scene,) = _scenes(sf)
    assert scene.state == IncidentState.CONFIRMED


def test_worker_applies_analyst_actions(sf):
    worker = _worker(sf)
    _converge(worker)
    (scene,) = _scenes(sf)
    AttackSceneActionRecorder(sf).record(
        OperatorTenantContext("op-1", "cred-1", "demo", OperatorRole.ANALYST),
        operator_display_name="Ada",
        projection_version="1",
        scene_id=scene.scene_id,
        action_type=OperationalActionType.MARK_CONTAINED,
        reason="Isolated",
    )
    _converge(worker)
    assert _scenes(sf)[0].state == IncidentState.CONTAINED


def test_shared_projectors_run_once_per_cycle(sf, capsys):
    _register_scene_version("2")
    capsys.readouterr()
    worker = _worker(sf, versions=("1", "2", "1"))
    assert len(worker.chains) == 2
    for report in _converge(worker):
        identities = [s.identity for s in report.steps]
        assert len(identities) == len(set(identities)) == 5
    assert _scenes(sf, "1")[0].scene_id == _scenes(sf, "2")[0].scene_id


def test_paused_projector_stops_its_downstream(sf):
    projections = ProjectionRepository(sf)
    chain = build_attack_scene_chain(sf, "1")
    relationship = chain[1].identity
    projections.pause_projector(relationship)
    worker = _worker(sf)
    for _ in range(5):
        report = worker.run_cycle()
    by_name = {s.identity.name: s.status for s in report.steps}
    assert by_name == {
        "entity-projection": StepStatus.CAUGHT_UP,
        "relationship-projection": StepStatus.PAUSED,
        "correlation-projection": StepStatus.SKIPPED,
        "attack-scene-projection": StepStatus.SKIPPED,
    }
    assert _scenes(sf) == ()
    projections.resume_projector(relationship)
    _converge(worker)
    assert _scenes(sf)[0].state == IncidentState.CONFIRMED


def test_dependency_race_waits_and_busy_is_skipped(sf, monkeypatch):
    worker = _worker(sf)
    _converge(worker)
    late = ScenarioRepository(SCENARIOS).load("initial-access-demo")[0]
    ObservationRepository(sf).put(late.model_copy(update={"id": "late-observation"}))
    scene_step = worker.chains[0][3]
    assert worker._run_step(scene_step).status == StepStatus.WAITING

    def busy(*args, **kwargs):
        raise ProjectorBusy("locked by another runner")

    monkeypatch.setattr(worker_module.ProjectionRunner, "run_batch", busy)
    report = worker.run_cycle()
    assert [s.status for s in report.steps] == [
        StepStatus.BUSY,
        StepStatus.SKIPPED,
        StepStatus.SKIPPED,
        StepStatus.SKIPPED,
    ]
    monkeypatch.undo()
    _converge(worker)


def test_run_forever_stops_and_sleeps_only_when_idle(sf):
    stop = threading.Event()
    sleeps = []

    def fake_sleep(seconds):
        sleeps.append(seconds)
        if len(sleeps) == 2:
            stop.set()

    worker = ProjectionWorker.for_attack_scene_versions(
        sf, ["1"], idle_seconds=1.5, sleep=fake_sleep
    )
    cycles = worker.run_forever(stop)
    assert stop.is_set() and sleeps == [1.5, 1.5]
    assert cycles == 3, "the working cycle does not sleep; only the two idle cycles do"
    assert _scenes(sf)[0].state == IncidentState.CONFIRMED
    assert _worker(sf).run_forever(max_cycles=3) == 3


def test_worker_cli(sf, capsys):
    assert (
        admin.main(
            [
                "worker",
                "run",
                "--attack-scene-version",
                "1",
                "--max-cycles",
                "10",
                "--idle-seconds",
                "0",
                "--limit",
                "3",
            ]
        )
        == 0
    )
    out = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert out == {"cycles": 10, "stopped": False}
    assert _scenes(sf)[0].state == IncidentState.CONFIRMED
    assert admin.main(["worker", "run", "--attack-scene-version", "9"]) == 1
    assert "not registered" in capsys.readouterr().err


def test_worker_logs_progress_and_halts_once(sf, caplog):
    import logging

    caplog.set_level(logging.INFO, logger="correlis.worker")
    worker = _worker(sf)
    worker.run_cycle()
    progress = [r.getMessage() for r in caplog.records if "processed=" in r.getMessage()]
    assert len(progress) == 4 and all("processed=7" in m for m in progress)
    caplog.clear()
    relationship = worker.chains[0][1].identity
    ProjectionRepository(sf).pause_projector(relationship)
    ObservationRepository(sf).put(
        ScenarioRepository(SCENARIOS)
        .load("initial-access-demo")[0]
        .model_copy(update={"id": "after-pause"})
    )
    for _ in range(3):
        worker.run_cycle()
    paused = [r for r in caplog.records if "status=paused" in r.getMessage()]
    assert len(paused) == 1, "state changes are logged once, not every cycle"


def test_worker_cli_waits_for_configuration(sf, capsys):
    from correlis_store import AttackSceneProjectionRepository

    def register_later():
        threading.Event().wait(0.3)
        AttackSceneProjectionRepository(sf).register_projection(
            projection_version="2",
            entity_projection_version="1",
            relationship_projection_version="1",
            correlation_projection_version="1",
        )

    registrar = threading.Thread(target=register_later)
    registrar.start()
    code = admin.main(
        [
            "worker",
            "run",
            "--attack-scene-version",
            "2",
            "--wait-for-configuration",
            "--idle-seconds",
            "0.05",
            "--max-cycles",
            "2",
        ]
    )
    registrar.join()
    assert code == 0
    captured = capsys.readouterr()
    assert json.loads(captured.out.strip().splitlines()[-1]) == {"cycles": 2, "stopped": False}
    assert _scenes(sf, "2")[0].state == IncidentState.CONFIRMED
