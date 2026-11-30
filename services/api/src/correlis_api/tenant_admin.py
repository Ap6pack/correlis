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
