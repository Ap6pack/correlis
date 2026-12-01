"""Read-only, tenant-scoped Attack Scene routes for operators.

Responses deliberately omit Correlis's global ingest sequence values. The sequence
is shared across tenants, so exposing it would reveal other tenants' ingestion
volume. Ordering produced from it is preserved.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime
from typing import Annotated, Literal

from correlis_schema import IncidentState, OperationalActionType
from correlis_store import (
    SCENE_ACTION_TYPES,
    AttackSceneActionRecorder,
    AttackSceneLineage,
    AttackSceneRepository,
    AuthenticatedOperatorPrincipal,
    EntityRepository,
    IdempotencyKeyReused,
    ObservationPageAnchor,
    OperatorRole,
    OperatorTenantContext,
    ProjectedAttackScene,
    ProjectedRelationship,
    RelationshipRepository,
    SceneActionError,
    SceneActionNotApplicable,
    SceneNotFound,
    SceneReviewSummary,
    SceneSearch,
    get_relationship_reviews,
    get_scene_review_summaries,
    list_scene_actions,
    summarize_scene_reviews,
)
from correlis_store.analyst_actions import TriggerDescription, describe_triggers
from correlis_store.relationship_actions import disputed_relationships_as_of
from fastapi import APIRouter, Depends, Header, HTTPException, Path, Query, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from .dependencies import get_database_session
from .operator_auth import NOT_FOUND, get_authenticated_operator, require_tenant_role
from .pagination import PaginationCursorError, decode_cursor, encode_cursor
from .relationships import RelationshipReviewResponse, review_response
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
Analyst = Annotated[OperatorTenantContext, Depends(require_tenant_role(OperatorRole.ANALYST))]


class SceneReviewSummaryResponse(BaseModel):
    """Analyst review annotations; they never change scene membership or state."""

    disputed: bool
    root_relationship_id: str | None
    root_review_status: str | None
    root_disputed: bool
    relationship_count: int
    confirmed: int
    rejected: int
    suppressed: int
    unreviewed: int


class SceneWithdrawalResponse(BaseModel):
    """Set when an analyst disputed the scene's root or every derivation of it."""

    reason_code: str
    withdrawn_at: datetime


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
    review_summary: SceneReviewSummaryResponse
    withdrawn: SceneWithdrawalResponse | None = None


class AttackScenePageMetadata(BaseModel):
    limit: int
    returned: int
    has_more: bool
    next_after_scene_id: str | None
    next_cursor: str | None = None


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
    entity_type: str | None = None
    label: str | None = None


class SceneRelationshipMember(BaseModel):
    relationship_id: str
    relationship_projection_version: str
    first_seen: datetime
    last_seen: datetime
    review: RelationshipReviewResponse
    relationship_type: str | None = None
    provenance: str | None = None
    rule_id: str | None = None
    source_entity_id: str | None = None
    target_entity_id: str | None = None


class SceneObservationMember(BaseModel):
    observation_id: str
    event_time: datetime


class TransitionTrigger(BaseModel):
    kind: str
    occurred_at: datetime
    action_type: str | None = None
    actor_display_name: str | None = None
    target_type: str | None = None
    target_id: str | None = None


class SceneStateTransition(BaseModel):
    trigger_observation_id: str
    from_state: IncidentState
    to_state: IncidentState
    reason_code: str
    created_at: datetime
    trigger: TransitionTrigger | None = None


class AttackSceneLineageResponse(BaseModel):
    request_id: str
    tenant_id: str
    scene: AttackSceneResponse
    entities: list[SceneEntityMember]
    relationships: list[SceneRelationshipMember]
    observations: list[SceneObservationMember]
    state_transitions: list[SceneStateTransition]


def _summary(summary: SceneReviewSummary) -> SceneReviewSummaryResponse:
    return SceneReviewSummaryResponse(
        disputed=summary.disputed,
        root_relationship_id=summary.root_relationship_id,
        root_review_status=(
            summary.root_review_status.value if summary.root_review_status else None
        ),
        root_disputed=summary.root_disputed,
        relationship_count=summary.relationship_count,
        confirmed=summary.confirmed,
        rejected=summary.rejected,
        suppressed=summary.suppressed,
        unreviewed=summary.unreviewed,
    )


def _scene(scene: ProjectedAttackScene, summary: SceneReviewSummary) -> AttackSceneResponse:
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
        review_summary=_summary(summary),
        withdrawn=(
            SceneWithdrawalResponse(
                reason_code=scene.withdrawn_reason, withdrawn_at=scene.withdrawn_at
            )
            if scene.withdrawn_reason is not None and scene.withdrawn_at is not None
            else None
        ),
    )


def _edge_fields(edge: ProjectedRelationship | None) -> dict[str, str | None]:
    if edge is None:
        return {}
    return {
        "relationship_type": str(edge.relationship_type),
        "provenance": str(edge.provenance),
        "rule_id": edge.rule_id,
        "source_entity_id": edge.source_entity_id,
        "target_entity_id": edge.target_entity_id,
    }


def _trigger(value: TriggerDescription | None) -> TransitionTrigger | None:
    if value is None:
        return None
    return TransitionTrigger(
        kind=value.kind,
        occurred_at=value.occurred_at,
        action_type=value.action_type,
        actor_display_name=value.actor_display_name,
        target_type=value.target_type,
        target_id=value.target_id,
    )


def _lineage(session: Session, request_id: str, tenant_id: str, lineage: AttackSceneLineage):
    member_ids = [r.relationship_id for r in lineage.relationships]
    reviews = get_relationship_reviews(session, tenant_id=tenant_id, relationship_ids=member_ids)
    summary = summarize_scene_reviews(lineage.scene.scene_id, member_ids, reviews)
    edges = RelationshipRepository(session).get_relationships(
        lineage.scene.relationship_projection_version, tenant_id, member_ids
    )
    triggers = describe_triggers(
        session,
        tenant_id=tenant_id,
        observation_ids=[t.trigger_observation_id for t in lineage.state_transitions],
    )
    nodes = EntityRepository(session).get_entities(
        lineage.scene.entity_projection_version,
        tenant_id,
        [e.entity_id for e in lineage.entities],
    )
    return AttackSceneLineageResponse(
        request_id=request_id,
        tenant_id=tenant_id,
        scene=_scene(lineage.scene, summary),
        entities=[
            SceneEntityMember(
                entity_id=e.entity_id,
                entity_projection_version=e.entity_projection_version,
                first_seen=e.first_seen,
                last_seen=e.last_seen,
                entity_type=str(nodes[e.entity_id].entity_type) if e.entity_id in nodes else None,
                label=nodes[e.entity_id].label if e.entity_id in nodes else None,
            )
            for e in lineage.entities
        ],
        relationships=[
            SceneRelationshipMember(
                relationship_id=r.relationship_id,
                relationship_projection_version=r.relationship_projection_version,
                first_seen=r.first_seen,
                last_seen=r.last_seen,
                review=review_response(reviews[r.relationship_id]),
                **_edge_fields(edges.get(r.relationship_id)),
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
                trigger=_trigger(triggers.get(t.trigger_observation_id)),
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
    include_withdrawn: Annotated[bool, Query()] = False,
    q: Annotated[str | None, Query(min_length=1, max_length=128)] = None,
    seen_from: Annotated[datetime | None, Query()] = None,
    seen_to: Annotated[datetime | None, Query()] = None,
    disputed: Annotated[bool | None, Query()] = None,
    sort: Annotated[Literal["scene_id", "recent"], Query()] = "scene_id",
    cursor: Annotated[str | None, Query(max_length=4096)] = None,
) -> AttackSceneListResponse:
    """List scenes, optionally searched and filtered.

    ``q`` matches member entity IDs and labels; ``seen_from``/``seen_to`` keep scenes
    whose activity overlaps the window; ``disputed`` keeps scenes that do or do not
    have a rejected or suppressed member relationship. ``sort=recent`` orders by last
    activity and pages with ``next_cursor``; the default orders by scene ID and pages
    with ``after_scene_id``.
    """

    settings = request.app.state.settings
    effective_limit = min(limit or settings.query_default_page_size, settings.query_max_page_size)
    for name, value in (("seen_from", seen_from), ("seen_to", seen_to)):
        if value is not None and value.tzinfo is None:
            raise HTTPException(
                status_code=422,
                detail={"code": "invalid_time", "message": f"{name} must include a time zone."},
            )
    if seen_from and seen_to and seen_from > seen_to:
        raise HTTPException(
            status_code=422,
            detail={"code": "invalid_time_window", "message": "seen_from is after seen_to."},
        )
    search = SceneSearch(
        state=state,
        include_withdrawn=include_withdrawn,
        text=q.strip() if q and q.strip() else None,
        seen_from=seen_from,
        seen_to=seen_to,
        disputed=disputed,
        disputed_relationship_ids=(
            frozenset(
                disputed_relationships_as_of(
                    session, tenant_id=ctx.tenant_id, through_ingest_sequence=2**62
                )
            )
            if disputed is not None
            else frozenset()
        ),
        sort=sort,
    )
    fingerprint = _search_fingerprint(ctx.tenant_id, projection_version, search)
    after_last_seen = None
    if sort == "recent":
        if after_scene_id is not None:
            raise HTTPException(
                status_code=422,
                detail={"code": "invalid_cursor", "message": "sort=recent pages with cursor."},
            )
        if cursor is not None:
            try:
                anchor, cursor_fingerprint = decode_cursor(cursor)
            except PaginationCursorError as exc:
                raise HTTPException(
                    status_code=422,
                    detail={"code": "invalid_cursor", "message": "The cursor is invalid."},
                ) from exc
            if cursor_fingerprint != fingerprint:
                raise HTTPException(
                    status_code=422,
                    detail={
                        "code": "cursor_filter_mismatch",
                        "message": "The cursor belongs to a different search.",
                    },
                )
            after_last_seen, after_scene_id = anchor.event_time, anchor.observation_id
    elif cursor is not None:
        raise HTTPException(
            status_code=422,
            detail={"code": "invalid_cursor", "message": "Use after_scene_id with sort=scene_id."},
        )
    page = AttackSceneRepository(session).search_scene_page(
        projection_version=projection_version,
        tenant_id=ctx.tenant_id,
        search=search,
        limit=effective_limit,
        after_scene_id=after_scene_id,
        after_last_seen=after_last_seen,
    )
    summaries = get_scene_review_summaries(
        session,
        projection_version=projection_version,
        tenant_id=ctx.tenant_id,
        scene_ids=[s.scene_id for s in page.items],
    )
    next_cursor = None
    if sort == "recent" and page.next_after_last_seen and page.next_after_scene_id:
        next_cursor = encode_cursor(
            ObservationPageAnchor(page.next_after_last_seen, page.next_after_scene_id),
            fingerprint,
        )
    return AttackSceneListResponse(
        request_id=get_request_id(request),
        tenant_id=ctx.tenant_id,
        items=[_scene(s, summaries[s.scene_id]) for s in page.items],
        page=AttackScenePageMetadata(
            limit=effective_limit,
            returned=len(page.items),
            has_more=page.has_more,
            next_after_scene_id=page.next_after_scene_id if sort == "scene_id" else None,
            next_cursor=next_cursor,
        ),
    )


def _search_fingerprint(tenant_id: str, projection_version: str, search: SceneSearch) -> str:
    payload = {
        "tenant_id": tenant_id,
        "projection_version": projection_version,
        "state": search.state.value if search.state else None,
        "include_withdrawn": search.include_withdrawn,
        "text": search.text,
        "seen_from": search.seen_from.isoformat() if search.seen_from else None,
        "seen_to": search.seen_to.isoformat() if search.seen_to else None,
        "disputed": search.disputed,
        "sort": search.sort,
    }
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(raw).hexdigest()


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
    summary = get_scene_review_summaries(
        session,
        projection_version=projection_version,
        tenant_id=ctx.tenant_id,
        scene_ids=[scene_id],
    )[scene_id]
    return AttackSceneReadResponse(
        request_id=get_request_id(request),
        tenant_id=ctx.tenant_id,
        scene=_scene(scene, summary),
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
    return _lineage(session, get_request_id(request), ctx.tenant_id, lineage)


class SceneActionRequest(BaseModel):
    type: OperationalActionType
    reason: str = Field(min_length=1, max_length=4096)
    evidence_ids: list[str] = Field(default_factory=list, max_length=20)
    details: dict[str, str] = Field(default_factory=dict, max_length=20)


class RecordedSceneActionBody(BaseModel):
    id: str
    type: OperationalActionType
    scene_id: str
    observation_id: str
    occurred_at: datetime
    evidence_ids: list[str]


class SceneActionResponse(BaseModel):
    request_id: str
    tenant_id: str
    action: RecordedSceneActionBody
    scene_state: IncidentState
    pending_state: IncidentState | None
    replayed: bool


@router.post(
    "/scenes/{scene_id}/actions",
    response_model=SceneActionResponse,
    status_code=202,
)
def record_attack_scene_action(
    request: Request,
    body: SceneActionRequest,
    ctx: Analyst,
    principal: Annotated[AuthenticatedOperatorPrincipal, Depends(get_authenticated_operator)],
    session: Annotated[Session, Depends(get_database_session)],
    projection_version: ProjectionVersion,
    scene_id: SceneId,
    response: Response,
    idempotency_key: Annotated[
        str | None, Header(alias="Idempotency-Key", pattern=r"^[A-Za-z0-9._:-]{1,128}$")
    ] = None,
) -> SceneActionResponse:
    """Record an analyst action on a scene as an immutable ``analyst_action`` observation.

    State-changing actions (``mark_contained``, ``close_scene``) take effect when the
    Attack Scene projector next runs; ``pending_state`` reports the expected result.
    With an ``Idempotency-Key`` header, repeating the same request returns the
    original action with ``replayed: true`` and status 200.
    """

    if body.type not in SCENE_ACTION_TYPES:
        raise HTTPException(
            status_code=422,
            detail={
                "code": "scene_action_type_not_allowed",
                "message": "This action type is not accepted on attack scenes.",
                "allowed": sorted(t.value for t in SCENE_ACTION_TYPES),
            },
        )
    try:
        recorded = AttackSceneActionRecorder(session).record(
            ctx,
            operator_display_name=principal.display_name,
            projection_version=projection_version,
            scene_id=scene_id,
            action_type=body.type,
            reason=body.reason,
            evidence_ids=body.evidence_ids,
            details=body.details,
            idempotency_key=idempotency_key,
        )
    except IdempotencyKeyReused as exc:
        raise HTTPException(
            status_code=409, detail={"code": exc.code, "message": str(exc)}
        ) from exc
    except SceneNotFound as exc:
        raise HTTPException(status_code=404, detail=NOT_FOUND) from exc
    except SceneActionNotApplicable as exc:
        raise HTTPException(
            status_code=409,
            detail={
                "code": exc.code,
                "message": str(exc),
                "scene_state": exc.current_state.value,
            },
        ) from exc
    except SceneActionError as exc:
        raise HTTPException(
            status_code=422, detail={"code": exc.code, "message": str(exc)}
        ) from exc
    action = recorded.action
    if recorded.replayed:
        response.status_code = 200
    return SceneActionResponse(
        request_id=get_request_id(request),
        tenant_id=ctx.tenant_id,
        action=RecordedSceneActionBody(
            id=action.id,
            type=action.type,
            scene_id=scene_id,
            observation_id=recorded.observation.id,
            occurred_at=action.occurred_at,
            evidence_ids=[e.id for e in action.evidence],
        ),
        scene_state=recorded.scene_state,
        pending_state=recorded.pending_state,
        replayed=recorded.replayed,
    )


class SceneActionActor(BaseModel):
    operator_id: str | None
    display_name: str | None
    role: str | None


class SceneActionHistoryItem(BaseModel):
    id: str
    type: OperationalActionType
    occurred_at: datetime
    actor: SceneActionActor
    reason: str | None
    evidence_ids: list[str]
    details: dict[str, str]
    recorded_in_projection_version: str | None
    scene_state_at_request: IncidentState | None
    expected_state: IncidentState | None


class SceneActionPageMetadata(BaseModel):
    limit: int
    returned: int
    has_more: bool
    next_cursor: str | None


class SceneActionListResponse(BaseModel):
    request_id: str
    tenant_id: str
    scene_id: str
    items: list[SceneActionHistoryItem]
    page: SceneActionPageMetadata


def _history_fingerprint(tenant_id: str, projection_version: str, scene_id: str) -> str:
    raw = f"scene-actions\x00{tenant_id}\x00{projection_version}\x00{scene_id}".encode()
    return hashlib.sha256(raw).hexdigest()


def _optional_state(value) -> IncidentState | None:
    return IncidentState(value) if value else None


@router.get("/scenes/{scene_id}/actions", response_model=SceneActionListResponse)
def list_attack_scene_actions(
    request: Request,
    ctx: Viewer,
    session: Annotated[Session, Depends(get_database_session)],
    projection_version: ProjectionVersion,
    scene_id: SceneId,
    cursor: Annotated[str | None, Query(max_length=4096)] = None,
    limit: Annotated[int | None, Query(ge=1)] = None,
) -> SceneActionListResponse:
    """List analyst actions recorded on a scene, oldest first, including record-only actions."""

    scene = AttackSceneRepository(session).get_scene(
        projection_version=projection_version, tenant_id=ctx.tenant_id, scene_id=scene_id
    )
    if scene is None:
        raise HTTPException(status_code=404, detail=NOT_FOUND)
    fingerprint = _history_fingerprint(ctx.tenant_id, projection_version, scene_id)
    anchor = None
    if cursor is not None:
        try:
            anchor, cursor_fingerprint = decode_cursor(cursor)
        except PaginationCursorError as exc:
            raise HTTPException(
                status_code=422,
                detail={"code": "invalid_cursor", "message": "The cursor is invalid."},
            ) from exc
        if cursor_fingerprint != fingerprint:
            raise HTTPException(
                status_code=422,
                detail={"code": "invalid_cursor", "message": "The cursor is invalid."},
            )
    settings = request.app.state.settings
    effective_limit = min(limit or settings.query_default_page_size, settings.query_max_page_size)
    page = list_scene_actions(
        session, tenant_id=ctx.tenant_id, scene_id=scene_id, after=anchor, limit=effective_limit
    )
    items = []
    for action in page.items:
        attrs = action.attributes
        items.append(
            SceneActionHistoryItem(
                id=action.id,
                type=action.type,
                occurred_at=action.occurred_at,
                actor=SceneActionActor(
                    operator_id=attrs.get("operator_id"),
                    display_name=action.actor.display_name,
                    role=attrs.get("operator_role"),
                ),
                reason=action.reason,
                evidence_ids=[e.id for e in action.evidence],
                details=dict(attrs.get("details") or {}),
                recorded_in_projection_version=attrs.get("projection_version"),
                scene_state_at_request=_optional_state(attrs.get("scene_state_at_request")),
                expected_state=_optional_state(attrs.get("expected_state")),
            )
        )
    return SceneActionListResponse(
        request_id=get_request_id(request),
        tenant_id=ctx.tenant_id,
        scene_id=scene_id,
        items=items,
        page=SceneActionPageMetadata(
            limit=effective_limit,
            returned=len(items),
            has_more=page.next_anchor is not None,
            next_cursor=(
                encode_cursor(page.next_anchor, fingerprint) if page.next_anchor else None
            ),
        ),
    )
