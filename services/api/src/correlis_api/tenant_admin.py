"""Tenant administration over HTTP, for operators holding the tenant ``admin`` role.

Everything is scoped to the path tenant: projector health shows only this
tenant's backlog and failures, and grant changes touch only this tenant's
grants. Global operations (pausing projectors, retrying failures, creating
operators and credentials) stay in ``correlis-admin``.
"""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Any, Literal

from correlis_store import (
    GrantActor,
    LastTenantAdministrator,
    OperatorNotFound,
    OperatorRole,
    OperatorTenantContext,
    OperatorTenantGrantNotFound,
    TenantAdministration,
    TenantCollectorNotFound,
)
from fastapi import APIRouter, Depends, HTTPException, Path, Query, Request, Response
from pydantic import BaseModel, ConfigDict
from sqlalchemy.orm import Session

from .dependencies import get_database_session
from .operator_auth import require_tenant_role
from .request_context import get_request_id

router = APIRouter(prefix="/api/v1/tenants/{tenant_id}/admin", tags=["tenant administration"])
Admin = Annotated[OperatorTenantContext, Depends(require_tenant_role(OperatorRole.ADMIN))]
DB = Annotated[Session, Depends(get_database_session)]
OPERATOR_ID = Annotated[str, Path(pattern=r"^[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}$")]

LAST_ADMIN = {
    "code": "last_tenant_administrator",
    "message": "The tenant must keep at least one enabled administrator.",
}


class ProjectorStatusItem(BaseModel):
    name: str
    version: str
    status: str
    last_processed_at: datetime | None
    updated_at: datetime
    tenant_backlog: int
    tenant_backlog_capped: bool
    tenant_active_failures: int
    config: dict[str, Any] | None


class ProjectorStatusResponse(BaseModel):
    request_id: str
    tenant_id: str
    items: list[ProjectorStatusItem]


class FailureItem(BaseModel):
    projector_name: str
    projector_version: str
    observation_id: str
    status: str
    attempt_count: int
    error_code: str
    error_type: str
    safe_message: str
    first_failed_at: datetime
    last_failed_at: datetime
    resolved_at: datetime | None


class FailureResponse(BaseModel):
    request_id: str
    tenant_id: str
    items: list[FailureItem]


class GrantItem(BaseModel):
    operator_id: str
    display_name: str
    operator_status: str
    role: str
    granted_by: str
    granted_at: datetime
    updated_at: datetime


class GrantListResponse(BaseModel):
    request_id: str
    tenant_id: str
    items: list[GrantItem]


class GrantChangeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    role: Literal["viewer", "analyst", "admin"]


class GrantChangeResponse(BaseModel):
    request_id: str
    tenant_id: str
    grant: GrantItem
    change: Literal["granted", "role_changed", "unchanged"]


class GrantEventItem(BaseModel):
    event_id: str
    operator_id: str
    action: str
    from_role: str | None
    to_role: str | None
    actor_operator_id: str
    request_id: str | None
    occurred_at: datetime


class GrantEventResponse(BaseModel):
    request_id: str
    tenant_id: str
    items: list[GrantEventItem]


class CollectorCredentialItem(BaseModel):
    credential_id: str
    name: str
    state: Literal["active", "expired", "revoked"]
    created_at: datetime
    expires_at: datetime | None
    revoked_at: datetime | None
    last_used_at: datetime | None


class CollectorItem(BaseModel):
    collector_id: str
    name: str
    source: str
    status: str
    created_at: datetime
    disabled_at: datetime | None
    last_authenticated_at: datetime | None
    latest_event_time: datetime | None
    auth_failures_24h: int
    credentials: list[CollectorCredentialItem]


class CollectorListResponse(BaseModel):
    request_id: str
    tenant_id: str
    items: list[CollectorItem]


class CollectorChangeResponse(BaseModel):
    request_id: str
    tenant_id: str
    collector_id: str
    change: Literal["changed", "unchanged"]


class CollectorEventItem(BaseModel):
    event_id: str
    collector_id: str
    credential_id: str | None
    action: str
    actor_operator_id: str
    request_id: str | None
    occurred_at: datetime


class CollectorEventResponse(BaseModel):
    request_id: str
    tenant_id: str
    items: list[CollectorEventItem]


COLLECTOR_ID = Annotated[str, Path(pattern=r"^[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}$")]
CREDENTIAL_ID = Annotated[str, Path(pattern=r"^[A-Za-z0-9-]{1,36}$")]
COLLECTOR_NOT_FOUND = {"code": "not_found", "message": "No such collector or credential here."}


def _actor(request: Request, ctx: OperatorTenantContext) -> GrantActor:
    return GrantActor(ctx.operator_id, ctx.credential_id, get_request_id(request))


@router.get("/projectors", response_model=ProjectorStatusResponse)
def list_projectors(request: Request, ctx: Admin, session: DB) -> ProjectorStatusResponse:
    """Every registered projector with this tenant's backlog and active failures."""

    items = TenantAdministration(session).projector_statuses(ctx.tenant_id)
    return ProjectorStatusResponse(
        request_id=get_request_id(request),
        tenant_id=ctx.tenant_id,
        items=[ProjectorStatusItem.model_validate(i, from_attributes=True) for i in items],
    )


@router.get("/projector-failures", response_model=FailureResponse)
def list_failures(
    request: Request,
    ctx: Admin,
    session: DB,
    status: Annotated[Literal["active", "resolved", "all"], Query()] = "active",
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
) -> FailureResponse:
    items = TenantAdministration(session).failures(
        ctx.tenant_id, status=None if status == "all" else status, limit=limit
    )
    return FailureResponse(
        request_id=get_request_id(request),
        tenant_id=ctx.tenant_id,
        items=[FailureItem.model_validate(i, from_attributes=True) for i in items],
    )


@router.get("/grants", response_model=GrantListResponse)
def list_grants(request: Request, ctx: Admin, session: DB) -> GrantListResponse:
    items = TenantAdministration(session).grants(ctx.tenant_id)
    return GrantListResponse(
        request_id=get_request_id(request),
        tenant_id=ctx.tenant_id,
        items=[GrantItem.model_validate(i, from_attributes=True) for i in items],
    )


@router.put("/grants/{operator_id}", response_model=GrantChangeResponse)
def put_grant(
    request: Request,
    ctx: Admin,
    session: DB,
    operator_id: OPERATOR_ID,
    body: GrantChangeRequest,
) -> GrantChangeResponse:
    """Grant an existing operator a role in this tenant, or change it."""

    try:
        grant, action = TenantAdministration(session).set_role(
            ctx.tenant_id, operator_id, body.role, actor=_actor(request, ctx)
        )
    except OperatorNotFound as exc:
        raise HTTPException(
            status_code=404,
            detail={"code": "operator_not_found", "message": "No operator has that ID."},
        ) from exc
    except LastTenantAdministrator as exc:
        raise HTTPException(status_code=409, detail=LAST_ADMIN) from exc
    return GrantChangeResponse(
        request_id=get_request_id(request),
        tenant_id=ctx.tenant_id,
        grant=GrantItem.model_validate(grant, from_attributes=True),
        change=action or "unchanged",
    )


@router.delete("/grants/{operator_id}", status_code=204)
def delete_grant(request: Request, ctx: Admin, session: DB, operator_id: OPERATOR_ID) -> Response:
    try:
        TenantAdministration(session).revoke(ctx.tenant_id, operator_id, actor=_actor(request, ctx))
    except OperatorTenantGrantNotFound as exc:
        raise HTTPException(
            status_code=404,
            detail={"code": "grant_not_found", "message": "That operator has no grant here."},
        ) from exc
    except LastTenantAdministrator as exc:
        raise HTTPException(status_code=409, detail=LAST_ADMIN) from exc
    return Response(status_code=204)


@router.get("/grant-events", response_model=GrantEventResponse)
def list_grant_events(
    request: Request,
    ctx: Admin,
    session: DB,
    limit: Annotated[int, Query(ge=1, le=500)] = 50,
) -> GrantEventResponse:
    items = TenantAdministration(session).events(ctx.tenant_id, limit=limit)
    return GrantEventResponse(
        request_id=get_request_id(request),
        tenant_id=ctx.tenant_id,
        items=[GrantEventItem.model_validate(i, from_attributes=True) for i in items],
    )


@router.get("/collectors", response_model=CollectorListResponse)
def list_collectors(request: Request, ctx: Admin, session: DB) -> CollectorListResponse:
    """The tenant's collectors with credential states and recent activity."""

    items = TenantAdministration(session).collectors(ctx.tenant_id)
    return CollectorListResponse(
        request_id=get_request_id(request),
        tenant_id=ctx.tenant_id,
        items=[CollectorItem.model_validate(i, from_attributes=True) for i in items],
    )


def _change(request, ctx, collector_id: str, changed: bool) -> CollectorChangeResponse:
    return CollectorChangeResponse(
        request_id=get_request_id(request),
        tenant_id=ctx.tenant_id,
        collector_id=collector_id,
        change="changed" if changed else "unchanged",
    )


@router.post(
    "/collectors/{collector_id}/credentials/{credential_id}/revoke",
    response_model=CollectorChangeResponse,
)
def revoke_collector_credential(
    request: Request,
    ctx: Admin,
    session: DB,
    collector_id: COLLECTOR_ID,
    credential_id: CREDENTIAL_ID,
) -> CollectorChangeResponse:
    """Revoke a collector credential immediately; open streams close at their next recheck."""

    try:
        changed = TenantAdministration(session).revoke_collector_credential(
            ctx.tenant_id, collector_id, credential_id, actor=_actor(request, ctx)
        )
    except TenantCollectorNotFound as exc:
        raise HTTPException(status_code=404, detail=COLLECTOR_NOT_FOUND) from exc
    return _change(request, ctx, collector_id, changed)


def _set_enabled(request, ctx, session, collector_id: str, enabled: bool):
    try:
        changed = TenantAdministration(session).set_collector_enabled(
            ctx.tenant_id, collector_id, enabled, actor=_actor(request, ctx)
        )
    except TenantCollectorNotFound as exc:
        raise HTTPException(status_code=404, detail=COLLECTOR_NOT_FOUND) from exc
    return _change(request, ctx, collector_id, changed)


@router.post("/collectors/{collector_id}/disable", response_model=CollectorChangeResponse)
def disable_collector(
    request: Request, ctx: Admin, session: DB, collector_id: COLLECTOR_ID
) -> CollectorChangeResponse:
    """Stop a collector from authenticating with any of its credentials."""

    return _set_enabled(request, ctx, session, collector_id, False)


@router.post("/collectors/{collector_id}/enable", response_model=CollectorChangeResponse)
def enable_collector(
    request: Request, ctx: Admin, session: DB, collector_id: COLLECTOR_ID
) -> CollectorChangeResponse:
    return _set_enabled(request, ctx, session, collector_id, True)


@router.get("/collector-events", response_model=CollectorEventResponse)
def list_collector_events(
    request: Request,
    ctx: Admin,
    session: DB,
    limit: Annotated[int, Query(ge=1, le=500)] = 50,
) -> CollectorEventResponse:
    items = TenantAdministration(session).collector_events(ctx.tenant_id, limit=limit)
    return CollectorEventResponse(
        request_id=get_request_id(request),
        tenant_id=ctx.tenant_id,
        items=[CollectorEventItem.model_validate(i, from_attributes=True) for i in items],
    )
