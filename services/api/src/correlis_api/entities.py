"""Read-only, tenant-scoped entity routes for operators.

Like the Attack Scene routes, responses omit global ingest sequence values,
which are shared across tenants.
"""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Any

from correlis_schema import EntityType
from correlis_store import (
    EntityRepository,
    OperatorRole,
    OperatorTenantContext,
    ProjectedEntity,
)
from fastapi import APIRouter, Depends, HTTPException, Path, Query, Request
from pydantic import BaseModel
from sqlalchemy.orm import Session

from .dependencies import get_database_session
from .operator_auth import NOT_FOUND, require_tenant_role
from .request_context import get_request_id

PROJECTION_VERSION_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$"
ENTITY_ID_PATTERN = r"^[^/\x00-\x1f\x7f]{1,256}$"
"""Entity IDs come from collectors; any printable value without ``/`` is addressable."""
MAX_LINEAGE_SECTION = 499
"""Repositories accept at most 500 rows; one extra row is read to detect truncation."""

router = APIRouter(
    prefix="/api/v1/tenants/{tenant_id}/entity-projections/{projection_version}",
    tags=["entities"],
)

ProjectionVersion = Annotated[str, Path(pattern=PROJECTION_VERSION_PATTERN)]
EntityId = Annotated[str, Path(pattern=ENTITY_ID_PATTERN)]
Viewer = Annotated[OperatorTenantContext, Depends(require_tenant_role(OperatorRole.VIEWER))]


class EntityResponse(BaseModel):
    entity_id: str
    projection_version: str
    entity_type: EntityType
    label: str
    canonical_key: str
    attributes: dict[str, Any]
    ontology_name: str
    ontology_version: str
    first_seen: datetime
    last_seen: datetime
    created_at: datetime
    updated_at: datetime


class EntityPageMetadata(BaseModel):
    limit: int
    returned: int
    has_more: bool
    next_after_entity_id: str | None


class EntityListResponse(BaseModel):
    request_id: str
    tenant_id: str
    items: list[EntityResponse]
    page: EntityPageMetadata


class EntityReadResponse(BaseModel):
    request_id: str
    tenant_id: str
    entity: EntityResponse


class EntityObservationRef(BaseModel):
    observation_id: str
    role: str
    event_time: datetime
    source: str
    sensor_id: str


class EntityEvidenceRef(BaseModel):
    evidence_id: str
    first_seen: datetime
    last_seen: datetime


class EntityIdentityClaimResponse(BaseModel):
    identity_key_name: str
    value_sha256: str
    value: dict[str, Any]
    first_seen: datetime
    last_seen: datetime


class LineageTruncation(BaseModel):
    limit: int
    observations: bool
    evidence: bool
    identity_claims: bool


class EntityLineageResponse(BaseModel):
    request_id: str
    tenant_id: str
    entity: EntityResponse
    observations: list[EntityObservationRef]
    evidence: list[EntityEvidenceRef]
    identity_claims: list[EntityIdentityClaimResponse]
    truncated: LineageTruncation


def entity_response(entity: ProjectedEntity) -> EntityResponse:
    return EntityResponse(
        entity_id=entity.entity_id,
        projection_version=entity.projection_version,
        entity_type=entity.entity_type,
        label=entity.label,
        canonical_key=entity.canonical_key,
        attributes=dict(entity.attributes),
        ontology_name=entity.ontology_name,
        ontology_version=entity.ontology_version,
        first_seen=entity.first_seen,
        last_seen=entity.last_seen,
        created_at=entity.created_at,
        updated_at=entity.updated_at,
    )


def _page_limit(request: Request, limit: int | None) -> int:
    settings = request.app.state.settings
    return min(limit or settings.query_default_page_size, settings.query_max_page_size)


@router.get("/entities", response_model=EntityListResponse)
def list_entities(
    request: Request,
    ctx: Viewer,
    session: Annotated[Session, Depends(get_database_session)],
    projection_version: ProjectionVersion,
    entity_type: Annotated[EntityType | None, Query()] = None,
    after_entity_id: Annotated[str | None, Query(pattern=ENTITY_ID_PATTERN)] = None,
    limit: Annotated[int | None, Query(ge=1)] = None,
) -> EntityListResponse:
    effective_limit = _page_limit(request, limit)
    page = EntityRepository(session).list_entities(
        projection_version,
        ctx.tenant_id,
        entity_type=entity_type,
        after_entity_id=after_entity_id,
        limit=effective_limit,
    )
    return EntityListResponse(
        request_id=get_request_id(request),
        tenant_id=ctx.tenant_id,
        items=[entity_response(e) for e in page.items],
        page=EntityPageMetadata(
            limit=effective_limit,
            returned=len(page.items),
            has_more=page.has_more,
            next_after_entity_id=page.next_entity_id,
        ),
    )


@router.get("/entities/{entity_id}", response_model=EntityReadResponse)
def get_entity(
    request: Request,
    ctx: Viewer,
    session: Annotated[Session, Depends(get_database_session)],
    projection_version: ProjectionVersion,
    entity_id: EntityId,
) -> EntityReadResponse:
    entity = EntityRepository(session).get_entity(projection_version, ctx.tenant_id, entity_id)
    if entity is None:
        raise HTTPException(status_code=404, detail=NOT_FOUND)
    return EntityReadResponse(
        request_id=get_request_id(request), tenant_id=ctx.tenant_id, entity=entity_response(entity)
    )


@router.get("/entities/{entity_id}/lineage", response_model=EntityLineageResponse)
def get_entity_lineage(
    request: Request,
    ctx: Viewer,
    session: Annotated[Session, Depends(get_database_session)],
    projection_version: ProjectionVersion,
    entity_id: EntityId,
    limit: Annotated[int | None, Query(ge=1)] = None,
) -> EntityLineageResponse:
    """Entity lineage with each section bounded by ``limit``; ``truncated`` flags overflow."""

    effective_limit = min(_page_limit(request, limit), MAX_LINEAGE_SECTION)
    probe = effective_limit + 1
    lineage = EntityRepository(session).get_lineage(
        projection_version,
        ctx.tenant_id,
        entity_id,
        observation_limit=probe,
        evidence_limit=probe,
        identity_claim_limit=probe,
    )
    if lineage is None:
        raise HTTPException(status_code=404, detail=NOT_FOUND)
    observations = list(lineage.observations)
    evidence = list(lineage.evidence)
    claims = list(lineage.identity_claims)
    return EntityLineageResponse(
        request_id=get_request_id(request),
        tenant_id=ctx.tenant_id,
        entity=entity_response(lineage.entity),
        observations=[
            EntityObservationRef(
                observation_id=o.observation_id,
                role=o.role,
                event_time=o.event_time,
                source=o.source,
                sensor_id=o.sensor_id,
            )
            for o in observations[:effective_limit]
        ],
        evidence=[
            EntityEvidenceRef(
                evidence_id=e.evidence_id, first_seen=e.first_seen, last_seen=e.last_seen
            )
            for e in evidence[:effective_limit]
        ],
        identity_claims=[
            EntityIdentityClaimResponse(
                identity_key_name=c.identity_key_name,
                value_sha256=c.value_sha256,
                value=dict(c.value),
                first_seen=c.first_seen,
                last_seen=c.last_seen,
            )
            for c in claims[:effective_limit]
        ],
        truncated=LineageTruncation(
            limit=effective_limit,
            observations=len(observations) > effective_limit,
            evidence=len(evidence) > effective_limit,
            identity_claims=len(claims) > effective_limit,
        ),
    )
