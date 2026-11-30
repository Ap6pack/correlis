"""Analyst review actions on relationships: confirm, reject, suppress.

Each action is an immutable ``analyst_action`` observation. A relationship's
review status is derived at read time from those observations, in
``(event_time, observation_id)`` order: the latest action sets the status.
Relationship IDs are deterministic across relationship projection versions, so
a review applies to the same edge in every graph version. Derivation, run order,
and projection rebuilds never change a review.

Reviews never rewrite an edge's own observed or deterministic provenance or the
correlation projection's derivation lineage. Attack Scene projections whose
policy prunes disputed edges read reviews *as of* the ingest sequence they plan
at (``disputed_relationships_as_of``), so rebuilds reproduce the same result.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum

from correlis_ontology import ANALYST_ACTION_SOURCE
from correlis_schema import (
    ActionTargetType,
    EventClass,
    Observation,
    OperationalAction,
    OperationalActionType,
)
from sqlalchemy import select
from sqlalchemy.orm import Session

from .analyst_actions import (
    ActionErrors,
    AnalystActionError,
    IdempotencyKeyReused,
    SessionSource,
    TargetActionPage,
    iter_target_actions,
    list_target_actions,
    record_analyst_action,
    target_action_from_observation,
)
from .models import ObservationIngestEntryRecord, ObservationRecord
from .observation_queries import ObservationPageAnchor
from .operators import OperatorTenantContext
from .relationship_repository import RelationshipRepository
from .repository import ObservationRepository


class RelationshipReviewStatus(StrEnum):
    UNREVIEWED = "unreviewed"
    CONFIRMED = "confirmed"
    REJECTED = "rejected"
    SUPPRESSED = "suppressed"


RELATIONSHIP_REVIEW_RULES: dict[OperationalActionType, RelationshipReviewStatus] = {
    OperationalActionType.CONFIRM_RELATIONSHIP: RelationshipReviewStatus.CONFIRMED,
    OperationalActionType.REJECT_RELATIONSHIP: RelationshipReviewStatus.REJECTED,
    OperationalActionType.SUPPRESS_RELATIONSHIP: RelationshipReviewStatus.SUPPRESSED,
}
RELATIONSHIP_ACTION_TYPES = frozenset(RELATIONSHIP_REVIEW_RULES)


class RelationshipActionError(AnalystActionError):
    code = "relationship_action_invalid"


class RelationshipActionNotAllowed(RelationshipActionError):
    code = "relationship_action_type_not_allowed"


class RelationshipActionNotApplicable(RelationshipActionError):
    code = "relationship_action_not_applicable"

    def __init__(self, message: str, current_status: RelationshipReviewStatus):
        super().__init__(message)
        self.current_status = current_status


class RelationshipActionEvidenceNotFound(RelationshipActionError):
    code = "relationship_action_evidence_not_found"


class RelationshipNotFound(RelationshipActionError):
    code = "not_found"


_RELATIONSHIP_ERRORS = ActionErrors(
    invalid=RelationshipActionError,
    evidence_not_found=RelationshipActionEvidenceNotFound,
    idempotency_key_reused=IdempotencyKeyReused,
)


@dataclass(frozen=True, slots=True)
class RelationshipReview:
    status: RelationshipReviewStatus
    action: OperationalAction | None


@dataclass(frozen=True, slots=True)
class RecordedRelationshipAction:
    action: OperationalAction
    observation: Observation
    review_status: RelationshipReviewStatus
    expected_review_status: RelationshipReviewStatus
    replayed: bool = False


def get_relationship_review(
    session_or_factory: SessionSource, *, tenant_id: str, relationship_id: str
) -> RelationshipReview:
    """Fold the relationship's review actions, oldest first; the latest one wins."""

    owned = not isinstance(session_or_factory, Session)
    session = session_or_factory() if owned else session_or_factory
    try:
        review = RelationshipReview(RelationshipReviewStatus.UNREVIEWED, None)
        for _, action in iter_target_actions(
            session,
            tenant_id=tenant_id,
            target_type=ActionTargetType.RELATIONSHIP,
            target_id=relationship_id,
        ):
            status = RELATIONSHIP_REVIEW_RULES.get(action.type)
            if status is not None:
                review = RelationshipReview(status, action)
        return review
    finally:
        if owned:
            session.close()


def get_relationship_reviews(
    session_or_factory: SessionSource, *, tenant_id: str, relationship_ids: Iterable[str]
) -> dict[str, RelationshipReview]:
    """Review status for many relationships with one scan of the tenant's actions.

    Every requested ID is present in the result; unreviewed IDs map to
    ``UNREVIEWED`` with no deciding action.
    """

    wanted = set(relationship_ids)
    reviews = {rid: RelationshipReview(RelationshipReviewStatus.UNREVIEWED, None) for rid in wanted}
    if not wanted:
        return reviews
    owned = not isinstance(session_or_factory, Session)
    session = session_or_factory() if owned else session_or_factory
    try:
        for _, action in iter_target_actions(
            session,
            tenant_id=tenant_id,
            target_type=ActionTargetType.RELATIONSHIP,
            target_id=None,
        ):
            status = RELATIONSHIP_REVIEW_RULES.get(action.type)
            if status is not None and action.target.id in wanted:
                reviews[action.target.id] = RelationshipReview(status, action)
        return reviews
    finally:
        if owned:
            session.close()


DISPUTED_REVIEW_STATUSES = frozenset(
    {RelationshipReviewStatus.REJECTED, RelationshipReviewStatus.SUPPRESSED}
)


def disputed_relationships_as_of(
    session: Session, *, tenant_id: str, through_ingest_sequence: int
) -> dict[str, RelationshipReviewStatus]:
    """Relationships whose review is rejected or suppressed, counting only actions
    ingested at or before ``through_ingest_sequence``.

    The deciding action is the latest by ``(event_time, observation_id)`` among
    those, matching read-time review status once every action is ingested.
    """

    rows = session.execute(
        select(ObservationRecord.payload_json)
        .join(
            ObservationIngestEntryRecord,
            (ObservationIngestEntryRecord.tenant_id == ObservationRecord.tenant_id)
            & (ObservationIngestEntryRecord.observation_id == ObservationRecord.observation_id),
        )
        .where(
            ObservationRecord.tenant_id == tenant_id,
            ObservationRecord.source == ANALYST_ACTION_SOURCE,
            ObservationRecord.event_class == EventClass.ANALYST_ACTION.value,
            ObservationIngestEntryRecord.ingest_sequence <= through_ingest_sequence,
        )
        .order_by(ObservationRecord.event_time, ObservationRecord.observation_id)
    ).scalars()
    latest: dict[str, RelationshipReviewStatus] = {}
    for payload in rows:
        parsed = target_action_from_observation(
            Observation.model_validate(payload), ActionTargetType.RELATIONSHIP
        )
        if parsed is None:
            continue
        status = RELATIONSHIP_REVIEW_RULES.get(parsed[0])
        if status is not None:
            latest[parsed[1]] = status
    return {rid: status for rid, status in latest.items() if status in DISPUTED_REVIEW_STATUSES}


class RelationshipActionRecorder:
    def __init__(
        self,
        session_or_factory: SessionSource,
        *,
        clock: Callable[[], datetime] | None = None,
    ):
        self._session_or_factory = session_or_factory
        self._relationships = RelationshipRepository(session_or_factory)
        self._observations = ObservationRepository(session_or_factory)
        self._clock = clock or (lambda: datetime.now(UTC))

    def record(
        self,
        context: OperatorTenantContext,
        *,
        operator_display_name: str,
        relationship_projection_version: str,
        relationship_id: str,
        action_type: OperationalActionType | str,
        reason: str,
        evidence_ids: list[str] | tuple[str, ...] = (),
        details: Mapping[str, str] | None = None,
        idempotency_key: str | None = None,
    ) -> RecordedRelationshipAction:
        """Validate and append a confirm, reject, or suppress action on a relationship.

        The relationship must exist in ``relationship_projection_version`` for the
        context tenant, and the action must change its current review status.
        """

        try:
            action_type = OperationalActionType(action_type)
        except ValueError as exc:
            raise RelationshipActionNotAllowed(f"unknown action type: {action_type}") from exc
        if action_type not in RELATIONSHIP_ACTION_TYPES:
            raise RelationshipActionNotAllowed(
                f"{action_type.value} is not allowed on relationships"
            )
        target_status = RELATIONSHIP_REVIEW_RULES[action_type]

        def preflight() -> dict[str, str | None]:
            relationship = self._relationships.get_relationship(
                relationship_projection_version, context.tenant_id, relationship_id
            )
            if relationship is None:
                raise RelationshipNotFound("relationship not found")
            current = get_relationship_review(
                self._session_or_factory,
                tenant_id=context.tenant_id,
                relationship_id=relationship_id,
            ).status
            if current == target_status:
                raise RelationshipActionNotApplicable(
                    f"relationship is already {current.value}", current
                )
            return {
                "review_status_at_request": current.value,
                "expected_review_status": target_status.value,
                "relationship_type": relationship.relationship_type.value,
                "relationship_provenance": relationship.provenance.value,
                "relationship_rule_id": relationship.rule_id,
            }

        recorded = record_analyst_action(
            self._observations,
            context,
            errors=_RELATIONSHIP_ERRORS,
            operator_display_name=operator_display_name,
            target_type=ActionTargetType.RELATIONSHIP,
            target_id=relationship_id,
            target_key="relationship_id",
            action_type=action_type,
            reason=reason,
            evidence_ids=evidence_ids,
            details=details,
            idempotency_key=idempotency_key,
            scope={"relationship_projection_version": relationship_projection_version},
            preflight=preflight,
            clock=self._clock,
        )
        attributes = recorded.action.attributes
        return RecordedRelationshipAction(
            recorded.action,
            recorded.observation,
            RelationshipReviewStatus(attributes["review_status_at_request"]),
            RelationshipReviewStatus(attributes["expected_review_status"]),
            replayed=recorded.replayed,
        )


RelationshipActionPage = TargetActionPage


def list_relationship_actions(
    session_or_factory: SessionSource,
    *,
    tenant_id: str,
    relationship_id: str,
    after: ObservationPageAnchor | None = None,
    limit: int = 50,
) -> RelationshipActionPage:
    """List Correlis-recorded actions on a relationship, oldest first."""

    return list_target_actions(
        session_or_factory,
        tenant_id=tenant_id,
        target_type=ActionTargetType.RELATIONSHIP,
        target_id=relationship_id,
        after=after,
        limit=limit,
    )
