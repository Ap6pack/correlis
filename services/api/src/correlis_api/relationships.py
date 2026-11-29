"""Tenant-scoped analyst review actions on relationships."""

from __future__ import annotations

import hashlib
from datetime import datetime
from typing import Annotated

from correlis_schema import (
    EntityType,
    OperationalAction,
    OperationalActionType,
    ProvenanceClass,
    RelationshipType,
)
from correlis_store import (
    RELATIONSHIP_ACTION_TYPES,
    AuthenticatedOperatorPrincipal,
    IdempotencyKeyReused,
    OperatorRole,
    OperatorTenantContext,
    ProjectedRelationship,
    RelationshipActionError,
    RelationshipActionNotApplicable,
    RelationshipActionRecorder,
    RelationshipNotFound,
    RelationshipRepository,
    RelationshipReview,
    RelationshipReviewStatus,
    get_relationship_review,
    get_relationship_reviews,
    list_relationship_actions,
)
from fastapi import APIRouter, Depends, Header, HTTPException, Path, Query, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from .dependencies import get_database_session
from .operator_auth import NOT_FOUND, get_authenticated_operator, require_tenant_role
from .pagination import PaginationCursorError, decode_cursor, encode_cursor
from .request_context import get_request_id

PROJECTION_VERSION_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$"
RELATIONSHIP_ID_PATTERN = r"^[A-Za-z0-9]{1,32}$"
IDEMPOTENCY_KEY_PATTERN = r"^[A-Za-z0-9._:-]{1,128}$"
ENTITY_ID_PATTERN = r"^[^/\x00-\x1f\x7f]{1,256}$"
RULE_ID_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$"
MAX_LINEAGE_SECTION = 499

router = APIRouter(
    prefix="/api/v1/tenants/{tenant_id}/relationship-projections/{projection_version}",
    tags=["relationship-actions"],
)

ProjectionVersion = Annotated[str, Path(pattern=PROJECTION_VERSION_PATTERN)]
RelationshipId = Annotated[str, Path(pattern=RELATIONSHIP_ID_PATTERN)]
Viewer = Annotated[OperatorTenantContext, Depends(require_tenant_role(OperatorRole.VIEWER))]
Analyst = Annotated[OperatorTenantContext, Depends(require_tenant_role(OperatorRole.ANALYST))]


class RelationshipActionRequest(BaseModel):
    type: OperationalActionType
    reason: str = Field(min_length=1, max_length=4096)
    evidence_ids: list[str] = Field(default_factory=list, max_length=20)
    details: dict[str, str] = Field(default_factory=dict, max_length=20)


class RecordedRelationshipActionBody(BaseModel):
    id: str
    type: OperationalActionType
    relationship_id: str
    observation_id: str
    occurred_at: datetime
    evidence_ids: list[str]


class RelationshipActionResponse(BaseModel):
    request_id: str
    tenant_id: str
    action: RecordedRelationshipActionBody
    review_status: RelationshipReviewStatus
    expected_review_status: RelationshipReviewStatus
    replayed: bool


class ActionActorResponse(BaseModel):
    operator_id: str | None
    display_name: str | None
    role: str | None


class RelationshipActionHistoryItem(BaseModel):
    id: str
    type: OperationalActionType
    occurred_at: datetime
    actor: ActionActorResponse
    reason: str | None
    evidence_ids: list[str]
    details: dict[str, str]
    recorded_in_projection_version: str | None
    review_status_at_request: RelationshipReviewStatus | None
    expected_review_status: RelationshipReviewStatus | None


class RelationshipReviewResponse(BaseModel):
    status: RelationshipReviewStatus
    action_id: str | None
    reviewed_at: datetime | None
    operator_id: str | None


class ActionPageMetadata(BaseModel):
    limit: int
    returned: int
    has_more: bool
    next_cursor: str | None


class RelationshipActionListResponse(BaseModel):
    request_id: str
    tenant_id: str
    relationship_id: str
    review: RelationshipReviewResponse
    items: list[RelationshipActionHistoryItem]
    page: ActionPageMetadata


def _require_relationship(
    session: Session, projection_version: str, tenant_id: str, relationship_id: str
) -> None:
    if (
        RelationshipRepository(session).get_relationship(
            projection_version, tenant_id, relationship_id
        )
        is None
    ):
        raise HTTPException(status_code=404, detail=NOT_FOUND)


def _status(value) -> RelationshipReviewStatus | None:
    return RelationshipReviewStatus(value) if value else None


def _history_item(action: OperationalAction) -> RelationshipActionHistoryItem:
    attrs = action.attributes
    return RelationshipActionHistoryItem(
        id=action.id,
        type=action.type,
        occurred_at=action.occurred_at,
        actor=ActionActorResponse(
            operator_id=attrs.get("operator_id"),
            display_name=action.actor.display_name,
            role=attrs.get("operator_role"),
        ),
        reason=action.reason,
        evidence_ids=[e.id for e in action.evidence],
        details=dict(attrs.get("details") or {}),
        recorded_in_projection_version=attrs.get("relationship_projection_version"),
        review_status_at_request=_status(attrs.get("review_status_at_request")),
        expected_review_status=_status(attrs.get("expected_review_status")),
    )


@router.post(
    "/relationships/{relationship_id}/actions",
    response_model=RelationshipActionResponse,
    status_code=202,
)
def record_relationship_action(
    request: Request,
    body: RelationshipActionRequest,
    ctx: Analyst,
    principal: Annotated[AuthenticatedOperatorPrincipal, Depends(get_authenticated_operator)],
    session: Annotated[Session, Depends(get_database_session)],
    projection_version: ProjectionVersion,
    relationship_id: RelationshipId,
    response: Response,
    idempotency_key: Annotated[
        str | None, Header(alias="Idempotency-Key", pattern=IDEMPOTENCY_KEY_PATTERN)
    ] = None,
) -> RelationshipActionResponse:
    """Confirm, reject, or suppress a relationship as an immutable analyst action.

    The new review status is effective immediately: review status is derived from
    the recorded actions at read time and needs no projector run.
    """

    if body.type not in RELATIONSHIP_ACTION_TYPES:
        raise HTTPException(
            status_code=422,
            detail={
                "code": "relationship_action_type_not_allowed",
                "message": "This action type is not accepted on relationships.",
                "allowed": sorted(t.value for t in RELATIONSHIP_ACTION_TYPES),
            },
        )
    try:
        recorded = RelationshipActionRecorder(session).record(
            ctx,
            operator_display_name=principal.display_name,
            relationship_projection_version=projection_version,
            relationship_id=relationship_id,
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
    except RelationshipNotFound as exc:
        raise HTTPException(status_code=404, detail=NOT_FOUND) from exc
    except RelationshipActionNotApplicable as exc:
        raise HTTPException(
            status_code=409,
            detail={
                "code": exc.code,
                "message": str(exc),
                "review_status": exc.current_status.value,
            },
        ) from exc
    except RelationshipActionError as exc:
        raise HTTPException(
            status_code=422, detail={"code": exc.code, "message": str(exc)}
        ) from exc
    if recorded.replayed:
        response.status_code = 200
    action = recorded.action
    return RelationshipActionResponse(
        request_id=get_request_id(request),
        tenant_id=ctx.tenant_id,
        action=RecordedRelationshipActionBody(
            id=action.id,
            type=action.type,
            relationship_id=relationship_id,
            observation_id=recorded.observation.id,
            occurred_at=action.occurred_at,
            evidence_ids=[e.id for e in action.evidence],
        ),
        review_status=recorded.review_status,
        expected_review_status=recorded.expected_review_status,
        replayed=recorded.replayed,
    )


def _history_fingerprint(tenant_id: str, projection_version: str, relationship_id: str) -> str:
    raw = f"relationship-actions\x00{tenant_id}\x00{projection_version}\x00{relationship_id}"
    return hashlib.sha256(raw.encode()).hexdigest()


@router.get(
    "/relationships/{relationship_id}/actions",
    response_model=RelationshipActionListResponse,
)
def list_relationship_review_actions(
    request: Request,
    ctx: Viewer,
    session: Annotated[Session, Depends(get_database_session)],
    projection_version: ProjectionVersion,
    relationship_id: RelationshipId,
    cursor: Annotated[str | None, Query(max_length=4096)] = None,
    limit: Annotated[int | None, Query(ge=1)] = None,
) -> RelationshipActionListResponse:
    """Return the relationship's current review status and its action history, oldest first."""

    _require_relationship(session, projection_version, ctx.tenant_id, relationship_id)
    fingerprint = _history_fingerprint(ctx.tenant_id, projection_version, relationship_id)
    anchor = None
    if cursor is not None:
        invalid = HTTPException(
            status_code=422, detail={"code": "invalid_cursor", "message": "The cursor is invalid."}
        )
        try:
            anchor, cursor_fingerprint = decode_cursor(cursor)
        except PaginationCursorError as exc:
            raise invalid from exc
        if cursor_fingerprint != fingerprint:
            raise invalid
    settings = request.app.state.settings
    effective_limit = min(limit or settings.query_default_page_size, settings.query_max_page_size)
    page = list_relationship_actions(
        session,
        tenant_id=ctx.tenant_id,
        relationship_id=relationship_id,
        after=anchor,
        limit=effective_limit,
    )
    review = get_relationship_review(
        session, tenant_id=ctx.tenant_id, relationship_id=relationship_id
    )
    decided = review.action
    items = [_history_item(action) for action in page.items]
    return RelationshipActionListResponse(
        request_id=get_request_id(request),
        tenant_id=ctx.tenant_id,
        relationship_id=relationship_id,
        review=RelationshipReviewResponse(
            status=review.status,
            action_id=decided.id if decided else None,
            reviewed_at=decided.occurred_at if decided else None,
            operator_id=decided.attributes.get("operator_id") if decided else None,
        ),
        items=items,
        page=ActionPageMetadata(
            limit=effective_limit,
            returned=len(items),
            has_more=page.next_anchor is not None,
            next_cursor=(
                encode_cursor(page.next_anchor, fingerprint) if page.next_anchor else None
            ),
        ),
    )


class RelationshipResponse(BaseModel):
    relationship_id: str
    projection_version: str
    relationship_type: RelationshipType
    provenance: ProvenanceClass
    rule_id: str | None
    rule_version: str | None
    source_entity_id: str
    source_entity_type: EntityType
    target_entity_id: str
    target_entity_type: EntityType
    confidence: float
    ontology_name: str
    ontology_version: str
    first_seen: datetime
    last_seen: datetime
    created_at: datetime
    updated_at: datetime
    review: RelationshipReviewResponse


class RelationshipPageMetadata(BaseModel):
    limit: int
    returned: int
    has_more: bool
    next_after_relationship_id: str | None


class RelationshipListResponse(BaseModel):
    request_id: str
    tenant_id: str
    items: list[RelationshipResponse]
    page: RelationshipPageMetadata


class RelationshipReadResponse(BaseModel):
    request_id: str
    tenant_id: str
    relationship: RelationshipResponse


class RelationshipObservationRef(BaseModel):
    observation_id: str
    event_time: datetime
    source: str
    sensor_id: str
    observation_confidence: float


class RelationshipEvidenceRef(BaseModel):
    evidence_id: str
    first_seen: datetime
    last_seen: datetime


class RelationshipDerivationResponse(BaseModel):
    trigger_observation_id: str
    correlation_projection_version: str
    rule_id: str
    rule_version: str
    event_time: datetime
    confidence: float
    reason_code: str
    support_relationship_ids: list[str]
    evidence: list[dict[str, str]]


class RelationshipLineageTruncation(BaseModel):
    limit: int
    observations: bool
    evidence: bool


class RelationshipLineageResponse(BaseModel):
    request_id: str
    tenant_id: str
    relationship: RelationshipResponse
    observations: list[RelationshipObservationRef]
    evidence: list[RelationshipEvidenceRef]
    derivations: list[RelationshipDerivationResponse]
    truncated: RelationshipLineageTruncation


def _review_response(review: RelationshipReview) -> RelationshipReviewResponse:
    decided = review.action
    return RelationshipReviewResponse(
        status=review.status,
        action_id=decided.id if decided else None,
        reviewed_at=decided.occurred_at if decided else None,
        operator_id=decided.attributes.get("operator_id") if decided else None,
    )


def _relationship_response(
    r: ProjectedRelationship, review: RelationshipReview
) -> RelationshipResponse:
    return RelationshipResponse(
        relationship_id=r.relationship_id,
        projection_version=r.projection_version,
        relationship_type=r.relationship_type,
        provenance=r.provenance,
        rule_id=r.rule_id,
        rule_version=r.rule_version,
        source_entity_id=r.source_entity_id,
        source_entity_type=r.source_entity_type,
        target_entity_id=r.target_entity_id,
        target_entity_type=r.target_entity_type,
        confidence=r.confidence,
        ontology_name=r.ontology_name,
        ontology_version=r.ontology_version,
        first_seen=r.first_seen,
        last_seen=r.last_seen,
        created_at=r.created_at,
        updated_at=r.updated_at,
        review=_review_response(review),
    )


def _page_limit(request: Request, limit: int | None) -> int:
    settings = request.app.state.settings
    return min(limit or settings.query_default_page_size, settings.query_max_page_size)


@router.get("/relationships", response_model=RelationshipListResponse)
def list_relationships(
    request: Request,
    ctx: Viewer,
    session: Annotated[Session, Depends(get_database_session)],
    projection_version: ProjectionVersion,
    relationship_type: Annotated[RelationshipType | None, Query()] = None,
    provenance: Annotated[ProvenanceClass | None, Query()] = None,
    rule_id: Annotated[str | None, Query(pattern=RULE_ID_PATTERN)] = None,
    source_entity_id: Annotated[str | None, Query(pattern=ENTITY_ID_PATTERN)] = None,
    target_entity_id: Annotated[str | None, Query(pattern=ENTITY_ID_PATTERN)] = None,
    after_relationship_id: Annotated[str | None, Query(pattern=RELATIONSHIP_ID_PATTERN)] = None,
    limit: Annotated[int | None, Query(ge=1)] = None,
) -> RelationshipListResponse:
    """List relationships with their current analyst review status."""

    effective_limit = _page_limit(request, limit)
    page = RelationshipRepository(session).list_relationships(
        projection_version,
        ctx.tenant_id,
        relationship_type=relationship_type,
        provenance=provenance,
        rule_id=rule_id,
        source_entity_id=source_entity_id,
        target_entity_id=target_entity_id,
        after_relationship_id=after_relationship_id,
        limit=effective_limit,
    )
    reviews = get_relationship_reviews(
        session,
        tenant_id=ctx.tenant_id,
        relationship_ids=[r.relationship_id for r in page.items],
    )
    return RelationshipListResponse(
        request_id=get_request_id(request),
        tenant_id=ctx.tenant_id,
        items=[_relationship_response(r, reviews[r.relationship_id]) for r in page.items],
        page=RelationshipPageMetadata(
            limit=effective_limit,
            returned=len(page.items),
            has_more=page.has_more,
            next_after_relationship_id=page.next_relationship_id,
        ),
    )


@router.get("/relationships/{relationship_id}", response_model=RelationshipReadResponse)
def get_relationship(
    request: Request,
    ctx: Viewer,
    session: Annotated[Session, Depends(get_database_session)],
    projection_version: ProjectionVersion,
    relationship_id: RelationshipId,
) -> RelationshipReadResponse:
    relationship = RelationshipRepository(session).get_relationship(
        projection_version, ctx.tenant_id, relationship_id
    )
    if relationship is None:
        raise HTTPException(status_code=404, detail=NOT_FOUND)
    review = get_relationship_review(
        session, tenant_id=ctx.tenant_id, relationship_id=relationship_id
    )
    return RelationshipReadResponse(
        request_id=get_request_id(request),
        tenant_id=ctx.tenant_id,
        relationship=_relationship_response(relationship, review),
    )


@router.get("/relationships/{relationship_id}/lineage", response_model=RelationshipLineageResponse)
def get_relationship_lineage(
    request: Request,
    ctx: Viewer,
    session: Annotated[Session, Depends(get_database_session)],
    projection_version: ProjectionVersion,
    relationship_id: RelationshipId,
    limit: Annotated[int | None, Query(ge=1)] = None,
) -> RelationshipLineageResponse:
    """Observation, evidence, and derivation lineage; ``truncated`` flags capped sections."""

    effective_limit = min(_page_limit(request, limit), MAX_LINEAGE_SECTION)
    probe = effective_limit + 1
    lineage = RelationshipRepository(session).get_lineage(
        projection_version,
        ctx.tenant_id,
        relationship_id,
        observation_limit=probe,
        evidence_limit=probe,
    )
    if lineage is None:
        raise HTTPException(status_code=404, detail=NOT_FOUND)
    review = get_relationship_review(
        session, tenant_id=ctx.tenant_id, relationship_id=relationship_id
    )
    observations = list(lineage.observations)
    evidence = list(lineage.evidence)
    derivations = []
    for d in lineage.derivations:
        supports = sorted(
            s.support_relationship_id
            for s in lineage.derivation_supports
            if s.trigger_observation_id == d.trigger_observation_id
        )
        roles = sorted(
            (e.evidence_id, e.evidence_role)
            for e in lineage.derivation_evidence
            if e.trigger_observation_id == d.trigger_observation_id
        )
        derivations.append(
            RelationshipDerivationResponse(
                trigger_observation_id=d.trigger_observation_id,
                correlation_projection_version=d.correlation_projection_version,
                rule_id=d.rule_id,
                rule_version=d.rule_version,
                event_time=d.event_time,
                confidence=d.confidence,
                reason_code=d.reason_code,
                support_relationship_ids=supports,
                evidence=[{"evidence_id": eid, "role": role} for eid, role in roles],
            )
        )
    return RelationshipLineageResponse(
        request_id=get_request_id(request),
        tenant_id=ctx.tenant_id,
        relationship=_relationship_response(lineage.relationship, review),
        observations=[
            RelationshipObservationRef(
                observation_id=o.observation_id,
                event_time=o.event_time,
                source=o.source,
                sensor_id=o.sensor_id,
                observation_confidence=o.observation_confidence,
            )
            for o in observations[:effective_limit]
        ],
        evidence=[
            RelationshipEvidenceRef(
                evidence_id=e.evidence_id, first_seen=e.first_seen, last_seen=e.last_seen
            )
            for e in evidence[:effective_limit]
        ],
        derivations=derivations,
        truncated=RelationshipLineageTruncation(
            limit=effective_limit,
            observations=len(observations) > effective_limit,
            evidence=len(evidence) > effective_limit,
        ),
    )
