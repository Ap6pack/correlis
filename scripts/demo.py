"""End-to-end demo: ingest the reference scenario and show the resulting Attack Scene.

Requires a running API (``make run``) and the local database (``make local-db``).
Everything is created in the ``demo`` tenant and the script is safe to re-run:
existing collectors, projections, and the demo operator are reused, and
re-ingested observations are reported as ``existing``.

Steps:

1. Register demo collectors (one per scenario source), the four projections, and
   an analyst operator with a short-lived token.
2. Ingest ``scenarios/initial-access-demo`` through ``POST /api/v1/observations``
   using each source's collector token, exactly as a real collector would.
3. Run the projector worker in-process until the projections are current.
4. Read the Attack Scene back through the operator API and print it.
"""

from __future__ import annotations

import json
import os
import sys
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Protocol
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

DEFAULT_BASE_URL = "http://localhost:8080"
TENANT = "demo"
SCENARIO = "initial-access-demo"
OPERATOR_ID = "demo-analyst"
VERSION = "1"
TOKEN_LIFETIME = timedelta(days=1)
ROOT = Path(__file__).resolve().parents[1]


class Transport(Protocol):
    def __call__(
        self, method: str, path: str, *, token: str | None = None, body: Any = None
    ) -> tuple[int, Any]: ...


def urllib_transport(base_url: str) -> Transport:
    def send(method, path, *, token=None, body=None):
        data = None if body is None else json.dumps(body).encode()
        request = Request(f"{base_url.rstrip('/')}{path}", data=data, method=method)
        request.add_header("Accept", "application/json")
        if data is not None:
            request.add_header("Content-Type", "application/json")
        if token:
            request.add_header("Authorization", f"Bearer {token}")
        try:
            with urlopen(request, timeout=30) as response:
                return response.status, json.loads(response.read() or b"null")
        except HTTPError as exc:
            return exc.code, json.loads(exc.read() or b"null")

    return send


@dataclass
class DemoResult:
    ingested: dict[str, int]
    scene: dict[str, Any]
    lineage: dict[str, Any]
    operator_token: str
    operator_token_expires_at: datetime


class DemoError(RuntimeError):
    pass


def _ensure_registered(session_factory) -> None:
    from correlis_store import (
        AttackSceneProjectionRepository,
        CorrelationRepository,
        ProjectionRepository,
        entity_projector_identity,
        relationship_projector_identity,
    )

    projections = ProjectionRepository(session_factory)
    for identity in (entity_projector_identity(VERSION), relationship_projector_identity(VERSION)):
        if projections.get_checkpoint(identity) is None:
            projections.register_projector(identity)
    correlations = CorrelationRepository(session_factory)
    if correlations.get_projection_config(VERSION) is None:
        correlations.register_projection(
            projection_version=VERSION,
            relationship_projection_version=VERSION,
            ruleset_name="correlis-sequence",
            ruleset_version="3",
        )
    scenes = AttackSceneProjectionRepository(session_factory)
    if scenes.get_projection_config(VERSION) is None:
        scenes.register_projection(
            projection_version=VERSION,
            entity_projection_version=VERSION,
            relationship_projection_version=VERSION,
            correlation_projection_version=VERSION,
        )


def _collector_tokens(session_factory, pepper: str, sources: set[str]) -> dict[str, str]:
    from correlis_store import CollectorRepository

    collectors = CollectorRepository(session_factory)
    expires = datetime.now(UTC) + TOKEN_LIFETIME
    tokens = {}
    for source in sorted(sources):
        collector_id = f"demo-{source}"
        if collectors.get_collector(TENANT, collector_id) is None:
            collectors.create_collector(
                tenant_id=TENANT, collector_id=collector_id, name=f"Demo {source}", source=source
            )
        else:
            collectors.enable_collector(TENANT, collector_id)
        issued = collectors.issue_credential(
            TENANT, collector_id, name="demo", pepper=pepper, expires_at=expires
        )
        tokens[source] = issued.token
    return tokens


def _operator_token(session_factory, pepper: str):
    from correlis_store import OperatorRepository, OperatorRole

    operators = OperatorRepository(session_factory)
    if operators.get_operator(OPERATOR_ID) is None:
        operators.create_operator(operator_id=OPERATOR_ID, display_name="Demo Analyst")
    else:
        operators.enable_operator(OPERATOR_ID)
    operators.grant_tenant_role(OPERATOR_ID, TENANT, OperatorRole.ANALYST, granted_by="demo")
    issued = operators.issue_credential(
        OPERATOR_ID,
        name="demo",
        pepper=pepper,
        expires_at=datetime.now(UTC) + TOKEN_LIFETIME,
    )
    return issued.token, issued.credential.expires_at


def _run_worker(session_factory, max_cycles: int = 200, pause: float = 0.1) -> None:
    """Bring projections current, cooperating with any worker that is already running.

    ``busy`` (another runner holds the projector) and ``waiting`` (an upstream
    projector is still catching up) are transient. Halted states stop the demo.
    """

    import time

    from correlis_store import ProjectionWorker, StepStatus

    transient = {StepStatus.BUSY, StepStatus.WAITING, StepStatus.SKIPPED}
    worker = ProjectionWorker.for_attack_scene_versions(session_factory, [VERSION], idle_seconds=0)
    for _ in range(max_cycles):
        cycle = worker.run_cycle()
        halted = [
            s
            for s in cycle.steps
            if s.status not in transient | {StepStatus.ADVANCED, StepStatus.CAUGHT_UP}
        ]
        if halted:
            step = halted[0]
            raise DemoError(
                f"projector {step.identity.name}/{step.identity.version} is {step.status}: "
                f"{step.detail or 'see correlis-admin projection-failures list'}"
            )
        if all(s.status == StepStatus.CAUGHT_UP for s in cycle.steps) and cycle.idle:
            return
        if not cycle.processed:
            time.sleep(pause)
    raise DemoError("projections did not converge")


def _deterministic(observation):
    """Pin fields the scenario loader fills from the clock or a random UUID.

    Observations are immutable by ID, so a re-run must submit byte-identical
    payloads to be reported as ``existing`` instead of conflicting.
    """

    evidence = [
        ref.model_copy(
            update={
                "id": f"{observation.id}-evidence-{index}",
                "collected_at": observation.event_time,
            }
        )
        for index, ref in enumerate(observation.evidence)
    ]
    return observation.model_copy(
        update={
            "tenant_id": TENANT,
            "ingest_time": observation.event_time,
            "evidence": evidence,
        }
    )


def run_demo(
    transport: Transport,
    session_factory,
    *,
    pepper: str,
    scenario_dir: Path = ROOT / "scenarios",
    log: Callable[[str], None] = print,
) -> DemoResult:
    from correlis_api.scenarios import ScenarioRepository

    status, _ = transport("GET", "/health/ready")
    if status != 200:
        raise DemoError(
            "the API is not ready; start it with `make run` and migrate with `make migrate`"
        )
    observations = ScenarioRepository(scenario_dir).load(SCENARIO)
    sources = {o.source for o in observations}

    log(f"Registering demo collectors, projections, and operator in tenant '{TENANT}'")
    _ensure_registered(session_factory)
    collector_tokens = _collector_tokens(session_factory, pepper, sources)
    operator_token, operator_expires = _operator_token(session_factory, pepper)

    log(f"Ingesting {len(observations)} observations from '{SCENARIO}' via the collector API")
    ingested = {"created": 0, "existing": 0}
    for observation in observations:
        body = _deterministic(observation).model_dump(mode="json")
        status, response = transport(
            "POST", "/api/v1/observations", token=collector_tokens[observation.source], body=body
        )
        if status not in (200, 201):
            raise DemoError(f"ingesting {observation.id} failed with {status}: {response}")
        ingested[response["disposition"]] += 1
    log(f"  created={ingested['created']} existing={ingested['existing']}")

    log("Running the projector worker until projections are current")
    _run_worker(session_factory)

    base = f"/api/v1/tenants/{TENANT}/attack-scene-projections/{VERSION}/scenes"
    status, page = transport("GET", base, token=operator_token)
    if status != 200 or not page["items"]:
        raise DemoError(f"no Attack Scene was produced ({status}: {page})")
    scene = page["items"][0]
    status, lineage = transport("GET", f"{base}/{scene['scene_id']}/lineage", token=operator_token)
    if status != 200:
        raise DemoError(f"reading scene lineage failed with {status}: {lineage}")
    return DemoResult(ingested, scene, lineage, operator_token, operator_expires)


def _print_result(result: DemoResult, base_url: str) -> None:
    scene, lineage = result.scene, result.lineage
    print()
    print(f"Attack Scene {scene['scene_id']}")
    print(f"  title:   {scene['title']}")
    print(f"  state:   {scene['state']}")
    print(f"  window:  {scene['first_seen']} -> {scene['last_seen']}")
    print(
        f"  members: {len(lineage['entities'])} entities, "
        f"{len(lineage['relationships'])} relationships, "
        f"{len(lineage['observations'])} observations"
    )
    for t in lineage["state_transitions"]:
        print(f"  transition: {t['from_state']} -> {t['to_state']} ({t['reason_code']})")
    print()
    expires = result.operator_token_expires_at.isoformat()
    print(f"Demo analyst token (expires {expires}; local demo use only):")
    print(f"  export CORRELIS_OPERATOR_TOKEN='{result.operator_token}'")
    scenes = f"{base_url}/api/v1/tenants/{TENANT}/attack-scene-projections/{VERSION}/scenes"
    print("Explore:")
    print(f'  curl -H "Authorization: Bearer $CORRELIS_OPERATOR_TOKEN" {scenes}')
    print(
        f'  curl -H "Authorization: Bearer $CORRELIS_OPERATOR_TOKEN" '
        f"{scenes}/{scene['scene_id']}/lineage"
    )
    print(f"  open {base_url}/docs")


def main() -> int:
    from correlis_store import create_database_engine, create_session_factory

    base_url = os.getenv("CORRELIS_BASE_URL", DEFAULT_BASE_URL)
    database_url = os.getenv("CORRELIS_DATABASE_URL")
    pepper = os.getenv("CORRELIS_CREDENTIAL_PEPPER")
    if not database_url or not pepper:
        print(
            "CORRELIS_DATABASE_URL and CORRELIS_CREDENTIAL_PEPPER are required "
            "(run `make local-setup` and load .env)",
            file=sys.stderr,
        )
        return 2
    engine = create_database_engine(database_url)
    try:
        result = run_demo(urllib_transport(base_url), create_session_factory(engine), pepper=pepper)
    except (DemoError, URLError, OSError) as exc:
        print(f"demo failed: {exc}", file=sys.stderr)
        return 1
    finally:
        engine.dispose()
    _print_result(result, base_url)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
