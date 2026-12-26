from __future__ import annotations

from pathlib import Path
from typing import Annotated

import pytest
from correlis_api.app import create_app
from correlis_api.operator_auth import TENANT_GUARD_ATTRIBUTE, require_tenant_role
from correlis_api.settings import Settings
from correlis_store import (
    CollectorRepository,
    OperatorRepository,
    OperatorRole,
    OperatorTenantContext,
)
from correlis_store.models import Base, OperatorAuthEventRecord
from fastapi import APIRouter, Depends, FastAPI
from fastapi.dependencies.models import Dependant
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session, sessionmaker

PEPPER = "non-production-test-pepper-value-32-bytes"
SCENARIOS = Path(__file__).parents[1] / "scenarios"
ALEMBIC_CONFIG = Path(__file__).parents[1] / "alembic.ini"
TENANT_PREFIX = "/api/v1/tenants/"


def _settings(**overrides) -> Settings:
    values = {
        "scenario_dir": SCENARIOS,
        "alembic_config_path": ALEMBIC_CONFIG,
        "credential_pepper": PEPPER,
    }
    values.update(overrides)
    return Settings(**values)


def _probe_router() -> APIRouter:
    router = APIRouter(prefix="/api/v1/tenants/{tenant_id}")

    @router.get("/probe/viewer")
    def viewer_probe(
        ctx: Annotated[OperatorTenantContext, Depends(require_tenant_role(OperatorRole.VIEWER))],
    ) -> dict[str, str]:
        return {"tenant_id": ctx.tenant_id, "role": ctx.role.value}

    @router.get("/probe/analyst")
    def analyst_probe(
        ctx: Annotated[OperatorTenantContext, Depends(require_tenant_role(OperatorRole.ANALYST))],
    ) -> dict[str, str]:
        return {"tenant_id": ctx.tenant_id, "role": ctx.role.value}

    return router


@pytest.fixture
def env(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'operators.sqlite'}", future=True)
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, class_=Session, expire_on_commit=False, future=True)
    operators = OperatorRepository(factory)
    operators.create_operator(operator_id="op-1", display_name="Ada Analyst")
    operators.grant_tenant_role("op-1", "tenant-a", OperatorRole.VIEWER, granted_by="test")
    issued = operators.issue_credential("op-1", name="laptop", pepper=PEPPER)
    collectors = CollectorRepository(factory)
    collectors.create_collector(
        tenant_id="tenant-a", collector_id="c-1", name="Outrider", source="outrider"
    )
    collector_token = collectors.issue_credential(
        "tenant-a", "c-1", name="primary", pepper=PEPPER
    ).token
    app = create_app(_settings(), engine=engine)
    app.include_router(_probe_router())
    with TestClient(app) as client:
        yield {
            "client": client,
            "factory": factory,
            "operators": operators,
            "token": issued.token,
            "credential_id": issued.credential.credential_id,
            "collector_token": collector_token,
        }


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _events(factory) -> list[OperatorAuthEventRecord]:
    with factory() as s:
        return list(
            s.scalars(select(OperatorAuthEventRecord).order_by(OperatorAuthEventRecord.occurred_at))
        )


def test_operators_me_returns_identity_and_grants(env):
    env["operators"].grant_tenant_role("op-1", "tenant-b", OperatorRole.ANALYST, granted_by="t")
    response = env["client"].get("/api/v1/operators/me", headers=_auth(env["token"]))
    assert response.status_code == 200
    assert response.json() == {
        "operator_id": "op-1",
        "display_name": "Ada Analyst",
        "credential_id": env["credential_id"],
        "tenants": [
            {"tenant_id": "tenant-a", "role": "viewer"},
            {"tenant_id": "tenant-b", "role": "analyst"},
        ],
    }


def test_missing_and_invalid_operator_credentials_are_rejected(env):
    client = env["client"]
    missing = client.get("/api/v1/operators/me")
    assert missing.status_code == 401
    assert missing.json()["detail"]["code"] == "operator_credentials_required"
    assert missing.headers["WWW-Authenticate"] == "Bearer"
    bad = client.get("/api/v1/operators/me", headers=_auth("correlis_op_v1.nope.nope"))
    assert bad.status_code == 401
    assert bad.json()["detail"]["code"] == "operator_authentication_failed"
    env["operators"].revoke_credential(env["credential_id"])
    revoked = client.get("/api/v1/operators/me", headers=_auth(env["token"]))
    assert revoked.status_code == 401
    assert revoked.json() == bad.json()


def test_disabled_operator_is_rejected(env):
    env["operators"].disable_operator("op-1")
    response = env["client"].get("/api/v1/operators/me", headers=_auth(env["token"]))
    assert response.status_code == 401
    assert response.json()["detail"]["code"] == "operator_authentication_failed"


def test_collector_and_operator_tokens_do_not_cross_boundaries(env):
    client = env["client"]
    as_operator = client.get("/api/v1/operators/me", headers=_auth(env["collector_token"]))
    assert as_operator.status_code == 401
    assert as_operator.json()["detail"]["code"] == "operator_authentication_failed"
    as_collector = client.get("/api/v1/collectors/me", headers=_auth(env["token"]))
    assert as_collector.status_code == 401
    assert as_collector.json()["detail"]["code"] == "collector_authentication_failed"
    tenant_route = client.get(
        "/api/v1/tenants/tenant-a/probe/viewer", headers=_auth(env["collector_token"])
    )
    assert tenant_route.status_code == 401


def test_tenant_role_guard_hides_denials_as_not_found(env):
    client = env["client"]
    ok = client.get("/api/v1/tenants/tenant-a/probe/viewer", headers=_auth(env["token"]))
    assert ok.status_code == 200
    assert ok.json() == {"tenant_id": "tenant-a", "role": "viewer"}

    no_grant = client.get("/api/v1/tenants/tenant-b/probe/viewer", headers=_auth(env["token"]))
    low_role = client.get("/api/v1/tenants/tenant-a/probe/analyst", headers=_auth(env["token"]))
    assert no_grant.status_code == low_role.status_code == 404
    assert no_grant.json() == low_role.json()
    assert no_grant.json()["detail"]["code"] == "not_found"

    unauthenticated = client.get("/api/v1/tenants/tenant-a/probe/viewer")
    assert unauthenticated.status_code == 401

    authz = [e for e in _events(env["factory"]) if e.event_kind == "authorization"]
    assert [(e.tenant_id, e.required_role, e.reason_code) for e in authz] == [
        ("tenant-a", "viewer", "tenant_authorized"),
        ("tenant-b", "viewer", "tenant_grant_missing"),
        ("tenant-a", "analyst", "tenant_role_insufficient"),
    ]
    assert all(e.request_path.startswith(TENANT_PREFIX) for e in authz)


def test_tenant_id_must_be_a_safe_identifier(env):
    response = env["client"].get(
        "/api/v1/tenants/bad%20tenant/probe/viewer", headers=_auth(env["token"])
    )
    assert response.status_code == 422
    assert not [e for e in _events(env["factory"]) if e.event_kind == "authorization"]


def test_operator_auth_reports_missing_pepper(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'nopepper.sqlite'}", future=True)
    Base.metadata.create_all(engine)
    app = create_app(_settings(credential_pepper=None), engine=engine)
    with TestClient(app) as client:
        response = client.get("/api/v1/operators/me", headers=_auth("correlis_op_v1.a.b"))
    assert response.status_code == 503
    assert response.json()["detail"]["code"] == "operator_authentication_not_configured"


def _guard_roles(dependant: Dependant, extra_dependencies=()) -> set[OperatorRole]:
    roles: set[OperatorRole] = set()
    for call in [d.dependency for d in extra_dependencies]:
        role = getattr(call, TENANT_GUARD_ATTRIBUTE, None)
        if role is not None:
            roles.add(role)
    for dep in dependant.dependencies:
        role = getattr(dep.call, TENANT_GUARD_ATTRIBUTE, None)
        if role is not None:
            roles.add(role)
        roles |= _guard_roles(dep)
    return roles


def _walk_routes(routes, inherited=()):
    """Yield (path, dependant, include-level dependencies) for every API route.

    FastAPI 0.165 and later wrap included routers in lazy ``_IncludedRouter`` objects whose
    routes are not in ``app.routes``. ``_tenant_route_guards`` cross-checks this
    walk against the public OpenAPI schema so internal changes cannot make the
    guard test pass without checking anything.
    """

    for route in routes:
        if isinstance(route, APIRoute):
            yield route.path, route.dependant, inherited
        elif hasattr(route, "effective_candidates"):
            deps = (*inherited, *route.include_context.dependencies)
            for candidate in route.effective_candidates():
                if hasattr(candidate, "effective_candidates"):
                    yield from _walk_routes([candidate], deps)
                elif isinstance(candidate.original_route, APIRoute):
                    original = candidate.original_route
                    yield route.include_context.path_for(original), original.dependant, deps


def _tenant_route_guards(app: FastAPI) -> dict[str, set[OperatorRole]]:
    guards = {
        path: _guard_roles(dependant, deps)
        for path, dependant, deps in _walk_routes(app.routes)
        if path.startswith(TENANT_PREFIX)
    }
    documented = {path for path in app.openapi()["paths"] if path.startswith(TENANT_PREFIX)}
    assert documented <= set(guards), f"route walk missed: {sorted(documented - set(guards))}"
    return guards


def _unguarded_tenant_routes(app: FastAPI) -> list[str]:
    return sorted(path for path, roles in _tenant_route_guards(app).items() if not roles)


def test_every_tenant_route_requires_a_tenant_role():
    app = create_app(_settings())
    guards = _tenant_route_guards(app)
    assert guards, "expected tenant-scoped routes to be registered"
    assert _unguarded_tenant_routes(app) == []


def test_guard_detection_walks_included_routers():
    app = FastAPI()
    app.include_router(_probe_router())
    leaky = APIRouter(prefix="/api/v1/tenants/{tenant_id}")

    @leaky.get("/leak")
    def leak(tenant_id: str) -> dict[str, str]:
        return {"tenant_id": tenant_id}

    app.include_router(leaky)
    guards = _tenant_route_guards(app)
    assert guards["/api/v1/tenants/{tenant_id}/probe/viewer"] == {OperatorRole.VIEWER}
    assert guards["/api/v1/tenants/{tenant_id}/probe/analyst"] == {OperatorRole.ANALYST}
    assert _unguarded_tenant_routes(app) == ["/api/v1/tenants/{tenant_id}/leak"]


def test_guard_detection_accepts_router_level_dependencies():
    app = FastAPI()
    guarded = APIRouter(prefix="/api/v1/tenants/{tenant_id}")

    @guarded.get("/router-guarded")
    def router_guarded() -> dict[str, str]:
        return {}

    app.include_router(guarded, dependencies=[Depends(require_tenant_role(OperatorRole.ADMIN))])
    assert _tenant_route_guards(app) == {
        "/api/v1/tenants/{tenant_id}/router-guarded": {OperatorRole.ADMIN}
    }
