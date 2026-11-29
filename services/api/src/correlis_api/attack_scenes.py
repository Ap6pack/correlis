"""Read-only, tenant-scoped Attack Scene routes for operators.

Responses deliberately omit Correlis's global ingest sequence values. The sequence
is shared across tenants, so exposing it would reveal other tenants' ingestion
volume. Ordering produced from it is preserved.
"""

from __future__ import annotations

from datetime import datetime
from typing import Annotated

from correlis_schema import IncidentState
from correlis_store import (
    AttackSceneLineage,
    AttackSceneRepository,
    OperatorRole,
    OperatorTenantContext,
    ProjectedAttackScene,
)
from fastapi import APIRouter, Depends, HTTPException, Path, Query, Request
from pydantic import BaseModel
from sqlalchemy.orm import Session

from .dependencies import get_database_session
from .operator_auth import NOT_FOUND, require_tenant_role
from .request_context import get_request_id

PROJECTION_VERSION_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$"
SCENE_ID_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$"

router = APIRouter(
    prefix="/api/v1/tenants/{tenant_id}/attack-scene-projections/{projection_version}",
    tags=["attack-scenes"],
)

ProjectionVersion = Annotated[str, Path(pattern=PROJECTION_VERSION_PATTERN)]
SceneId = Annotated[str, Path(pattern=SCENE_ID_PATTERN)]
Viewer = Annotated[OperatorTenantContext, Depends(require_tenant_role(OperatorRole.VIEWER))]


class AttackSceneResponse(BaseModel):
    scene_id: str
    projection_version: str
    entity_projection_version: str
    relationship_projection_version: str
    title: str
    state: IncidentState
    first_seen: datetime
    last_seen: datetime
    summary: str | None
    uncertainty: list[str]
    created_at: datetime
    updated_at: datetime


class AttackScenePageMetadata(BaseModel):
    limit: int
    returned: int
    has_more: bool
    next_after_scene_id: str | None


class AttackSceneListResponse(BaseModel):
    request_id: str
    tenant_id: str
    items: list[AttackSceneResponse]
    page: AttackScenePageMetadata


class AttackSceneReadResponse(BaseModel):
    request_id: str
    tenant_id: str
    scene: AttackSceneResponse


class SceneEntityMember(BaseModel):
    entity_id: str
    entity_projection_version: str
    first_seen: datetime
    last_seen: datetime


class SceneRelationshipMember(BaseModel):
    relationship_id: str
    relationship_projection_version: str
    first_seen: datetime
    last_seen: datetime


class SceneObservationMember(BaseModel):
    observation_id: str
    event_time: datetime


class SceneStateTransition(BaseModel):
    trigger_observation_id: str
    from_state: IncidentState
    to_state: IncidentState
    reason_code: str
    created_at: datetime


class AttackSceneLineageResponse(BaseModel):
    request_id: str
    tenant_id: str
    scene: AttackSceneResponse
    entities: list[SceneEntityMember]
    relationships: list[SceneRelationshipMember]
    observations: list[SceneObservationMember]
    state_transitions: list[SceneStateTransition]


def _scene(scene: ProjectedAttackScene) -> AttackSceneResponse:
    return AttackSceneResponse(
        scene_id=scene.scene_id,
        projection_version=scene.projection_version,
        entity_projection_version=scene.entity_projection_version,
        relationship_projection_version=scene.relationship_projection_version,
        title=scene.title,
        state=scene.state,
        first_seen=scene.first_seen,
        last_seen=scene.last_seen,
        summary=scene.summary,
        uncertainty=list(scene.uncertainty),
        created_at=scene.created_at,
        updated_at=scene.updated_at,
    )


def _lineage(request_id: str, tenant_id: str, lineage: AttackSceneLineage):
    return AttackSceneLineageResponse(
        request_id=request_id,
        tenant_id=tenant_id,
        scene=_scene(lineage.scene),
        entities=[
            SceneEntityMember(
                entity_id=e.entity_id,
                entity_projection_version=e.entity_projection_version,
                first_seen=e.first_seen,
                last_seen=e.last_seen,
            )
            for e in lineage.entities
        ],
        relationships=[
            SceneRelationshipMember(
                relationship_id=r.relationship_id,
                relationship_projection_version=r.relationship_projection_version,
                first_seen=r.first_seen,
                last_seen=r.last_seen,
            )
            for r in lineage.relationships
        ],
        observations=[
            SceneObservationMember(observation_id=o.observation_id, event_time=o.event_time)
            for o in lineage.observations
        ],
        state_transitions=[
            SceneStateTransition(
                trigger_observation_id=t.trigger_observation_id,
                from_state=t.from_state,
                to_state=t.to_state,
                reason_code=t.reason_code,
                created_at=t.created_at,
            )
            for t in lineage.state_transitions
        ],
    )


@router.get("/scenes", response_model=AttackSceneListResponse)
def list_attack_scenes(
    request: Request,
    ctx: Viewer,
    session: Annotated[Session, Depends(get_database_session)],
    projection_version: ProjectionVersion,
    state: Annotated[IncidentState | None, Query()] = None,
    after_scene_id: Annotated[str | None, Query(pattern=SCENE_ID_PATTERN)] = None,
    limit: Annotated[int | None, Query(ge=1)] = None,
) -> AttackSceneListResponse:
    settings = request.app.state.settings
    effective_limit = min(limit or settings.query_default_page_size, settings.query_max_page_size)
    page = AttackSceneRepository(session).list_scene_page(
        projection_version=projection_version,
        tenant_id=ctx.tenant_id,
        state=state,
        after_scene_id=after_scene_id,
        limit=effective_limit,
    )
    return AttackSceneListResponse(
        request_id=get_request_id(request),
        tenant_id=ctx.tenant_id,
        items=[_scene(s) for s in page.items],
        page=AttackScenePageMetadata(
            limit=effective_limit,
            returned=len(page.items),
            has_more=page.has_more,
            next_after_scene_id=page.next_after_scene_id,
        ),
    )


@router.get("/scenes/{scene_id}", response_model=AttackSceneReadResponse)
def get_attack_scene(
    request: Request,
    ctx: Viewer,
    session: Annotated[Session, Depends(get_database_session)],
    projection_version: ProjectionVersion,
    scene_id: SceneId,
) -> AttackSceneReadResponse:
    scene = AttackSceneRepository(session).get_scene(
        projection_version=projection_version, tenant_id=ctx.tenant_id, scene_id=scene_id
    )
    if scene is None:
        raise HTTPException(status_code=404, detail=NOT_FOUND)
    return AttackSceneReadResponse(
        request_id=get_request_id(request), tenant_id=ctx.tenant_id, scene=_scene(scene)
    )


@router.get("/scenes/{scene_id}/lineage", response_model=AttackSceneLineageResponse)
def get_attack_scene_lineage(
    request: Request,
    ctx: Viewer,
    session: Annotated[Session, Depends(get_database_session)],
    projection_version: ProjectionVersion,
    scene_id: SceneId,
) -> AttackSceneLineageResponse:
    lineage = AttackSceneRepository(session).get_lineage(
        projection_version=projection_version, tenant_id=ctx.tenant_id, scene_id=scene_id
    )
    if lineage is None:
        raise HTTPException(status_code=404, detail=NOT_FOUND)
    return _lineage(get_request_id(request), ctx.tenant_id, lineage)
