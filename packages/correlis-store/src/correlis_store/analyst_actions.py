"""Shared recording and history for analyst actions.

An analyst action is an immutable fact. Recording one appends an
``analyst_action`` observation (source ``correlis.action``) through the normal
durable ingest path. Target-specific modules (``scene_actions``,
``relationship_actions``) decide which actions are allowed and what they mean.
"""

from __future__ import annotations

import hashlib
import json
import re
import uuid
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from correlis_ontology import (
    ANALYST_ACTION_SOURCE,
    CORE_ONTOLOGY,
    operational_action_to_observation,
)
from correlis_schema import (
    ActionActor,
    ActionActorKind,
    ActionTarget,
    ActionTargetType,
    EntityRef,
    EntityType,
    EventClass,
    EvidenceRef,
    EvidenceType,
    Observation,
    OperationalAction,
    OperationalActionType,
)
from sqlalchemy import and_, or_, select
from sqlalchemy.orm import Session, sessionmaker

from .errors import ImmutableRecordConflict
from .models import ObservationRecord
from .observation_queries import ObservationPageAnchor
from .operators import OperatorTenantContext
from .repository import ObservationRepository

MAX_EVIDENCE_REFERENCES = 20
MAX_DETAIL_ENTRIES = 20
MAX_DETAIL_KEY_LENGTH = 64
MAX_DETAIL_VALUE_LENGTH = 256
IDEMPOTENCY_KEY_PATTERN = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_IDEMPOTENCY_NAMESPACE = uuid.UUID("6f1c3b0e-2f5c-4d0e-9a51-8f6f2c1d7a10")
_HISTORY_SCAN_BATCH = 200
MAX_HISTORY_PAGE_SIZE = 200

SessionSource = Session | sessionmaker[Session] | Callable[[], Session]


class AnalystActionError(Exception):
    code = "action_invalid"


class IdempotencyKeyReused(AnalystActionError):
    code = "idempotency_key_reused"


@dataclass(frozen=True, slots=True)
class ActionErrors:
    """Exception classes a target module raises for shared validation failures."""

    invalid: type[Exception]
    evidence_not_found: type[Exception]
    idempotency_key_reused: type[Exception]


@dataclass(frozen=True, slots=True)
class RecordedAction:
    action: OperationalAction
    observation: Observation
    replayed: bool


def operator_actor_id(operator_id: str) -> str:
    return f"identity:operator:{operator_id}"


def action_from_observation(observation: Observation) -> OperationalAction:
    """Rebuild the ``OperationalAction`` that an analyst-action observation records."""

    attributes = observation.attributes
    return OperationalAction(
        id=observation.correlation_keys["action_id"],
        tenant_id=observation.tenant_id,
        type=OperationalActionType(attributes["action_type"]),
        actor=ActionActor(
            id=observation.subject.id,
            kind=ActionActorKind(attributes["actor_kind"]),
            display_name=attributes.get("actor_display_name"),
        ),
        target=ActionTarget(**attributes["target"]),
        occurred_at=observation.event_time,
        reason=attributes.get("reason"),
        evidence=list(observation.evidence),
        attributes=dict(attributes.get("action_attributes") or {}),
    )


def target_action_from_observation(
    observation: Observation, target_type: ActionTargetType
) -> tuple[OperationalActionType, str] | None:
    """Return ``(action_type, target_id)`` for a Correlis-recorded action on ``target_type``.

    Only observations written by Correlis qualify: the reserved source, the
    analyst-action event class, an analyst actor, and a matching target type.
    """

    if (
        getattr(observation, "event_class", None) != EventClass.ANALYST_ACTION
        or getattr(observation, "source", None) != ANALYST_ACTION_SOURCE
    ):
        return None
    attributes = getattr(observation, "attributes", None) or {}
    target = attributes.get("target")
    if not isinstance(target, dict) or target.get("type") != target_type.value:
        return None
    if attributes.get("actor_kind") != ActionActorKind.ANALYST.value:
        return None
    try:
        action_type = OperationalActionType(attributes.get("action_type"))
    except ValueError:
        return None
    target_id = target.get("id")
    if not isinstance(target_id, str) or not target_id:
        return None
    return action_type, target_id


def _request_sha256(payload: dict[str, Any]) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(raw).hexdigest()


def _clean_details(details: Mapping[str, str] | None, errors: ActionErrors) -> dict[str, str]:
    details = dict(details or {})
    if len(details) > MAX_DETAIL_ENTRIES:
        raise errors.invalid(f"at most {MAX_DETAIL_ENTRIES} detail entries are allowed")
    for key, value in details.items():
        if not isinstance(key, str) or not 1 <= len(key) <= MAX_DETAIL_KEY_LENGTH:
            raise errors.invalid("detail keys must be 1-64 characters")
        if not isinstance(value, str) or len(value) > MAX_DETAIL_VALUE_LENGTH:
            raise errors.invalid("detail values must be strings of at most 256 characters")
    return details


def record_analyst_action(
    observations: ObservationRepository,
    context: OperatorTenantContext,
    *,
    errors: ActionErrors,
    operator_display_name: str,
    target_type: ActionTargetType,
    target_id: str,
    target_key: str,
    action_type: OperationalActionType,
    reason: str,
    evidence_ids: list[str] | tuple[str, ...],
    details: Mapping[str, str] | None,
    idempotency_key: str | None,
    scope: Mapping[str, str],
    preflight: Callable[[], Mapping[str, Any]],
    clock: Callable[[], datetime],
) -> RecordedAction:
    """Validate and append one analyst action, or replay an idempotent retry.

    ``scope`` (for example the projection version) and ``target_key``/``target_id``
    form part of the request fingerprint. ``preflight`` runs only for new actions;
    it performs target-specific checks and returns attributes to store with the
    action. With ``idempotency_key``, the action ID is derived from the tenant,
    the operator, and the key: repeating the same request replays the original
    action, and reusing the key for a different request raises
    ``errors.idempotency_key_reused``.
    """

    reason = (reason or "").strip()
    if not reason:
        raise errors.invalid("a reason is required")
    details = _clean_details(details, errors)
    evidence_ids = list(dict.fromkeys(evidence_ids))
    if len(evidence_ids) > MAX_EVIDENCE_REFERENCES:
        raise errors.invalid(f"at most {MAX_EVIDENCE_REFERENCES} evidence references are allowed")
    request_sha256 = _request_sha256(
        {
            "type": action_type.value,
            **scope,
            target_key: target_id,
            "reason": reason,
            "evidence_ids": evidence_ids,
            "details": details,
        }
    )

    def replay(observation: Observation) -> RecordedAction:
        action = action_from_observation(observation)
        if action.attributes.get("request_sha256") != request_sha256:
            raise errors.idempotency_key_reused(
                "idempotency key was already used for a different request"
            )
        return RecordedAction(action, observation, replayed=True)

    if idempotency_key is None:
        action_id = str(uuid.uuid4())
    else:
        if not IDEMPOTENCY_KEY_PATTERN.fullmatch(idempotency_key):
            raise errors.invalid("idempotency key must be 1-128 safe characters")
        action_id = str(
            uuid.uuid5(
                _IDEMPOTENCY_NAMESPACE,
                f"{context.tenant_id}\x00{context.operator_id}\x00{idempotency_key}",
            )
        )
        existing = observations.get(context.tenant_id, f"action:{action_id}")
        if existing is not None:
            return replay(existing)

    extra_attributes = dict(preflight())

    referenced: list[EvidenceRef] = []
    for evidence_id in evidence_ids:
        evidence = observations.get_evidence(context.tenant_id, evidence_id)
        if evidence is None:
            raise errors.evidence_not_found(f"evidence not found: {evidence_id}")
        referenced.append(evidence)

    now = clock()
    note = EvidenceRef(
        id=f"action-note:{action_id}",
        type=EvidenceType.ANALYST_NOTE,
        source=ANALYST_ACTION_SOURCE,
        locator=f"correlis-action://{action_id}/reason",
        sha256=hashlib.sha256(reason.encode("utf-8")).hexdigest(),
        collected_at=now,
        metadata={"action_id": action_id, "content": "action_reason"},
    )
    actor_id = operator_actor_id(context.operator_id)
    attributes: dict[str, Any] = {
        **scope,
        "operator_id": context.operator_id,
        "operator_credential_id": context.credential_id,
        "operator_role": context.role.value,
        **extra_attributes,
        "request_sha256": request_sha256,
    }
    if idempotency_key is not None:
        attributes["idempotency_key"] = idempotency_key
    if details:
        attributes["details"] = details
    action = OperationalAction(
        id=action_id,
        tenant_id=context.tenant_id,
        type=action_type,
        actor=ActionActor(
            id=actor_id, kind=ActionActorKind.ANALYST, display_name=operator_display_name
        ),
        target=ActionTarget(type=target_type, id=target_id),
        occurred_at=now,
        reason=reason,
        evidence=[note, *referenced],
        attributes=attributes,
    )
    observation = operational_action_to_observation(
        action,
        actor_entity=EntityRef(
            id=actor_id,
            type=EntityType.IDENTITY,
            label=operator_display_name,
            attributes={"operator_id": context.operator_id},
        ),
        registry=CORE_ONTOLOGY,
        ingest_time=now,
    )
    try:
        observations.put_with_result(observation)
    except ImmutableRecordConflict:
        # A concurrent request with the same idempotency key won the write.
        existing = observations.get(context.tenant_id, observation.id)
        if idempotency_key is None or existing is None:
            raise
        return replay(existing)
    return RecordedAction(action, observation, replayed=False)


@dataclass(frozen=True, slots=True)
class TargetActionPage:
    items: tuple[OperationalAction, ...]
    next_anchor: ObservationPageAnchor | None


def _aware(value: datetime) -> datetime:
    return value if value.tzinfo is not None else value.replace(tzinfo=UTC)


def iter_target_actions(
    session: Session,
    *,
    tenant_id: str,
    target_type: ActionTargetType,
    target_id: str | None,
    after: ObservationPageAnchor | None = None,
):
    """Yield ``(anchor, action)`` for Correlis-recorded actions on one target, oldest first.

    Scans the tenant's ``correlis.action`` observations in ``(event_time,
    observation_id)`` order through the ``(tenant_id, source, event_time)`` index
    and keeps those on the target. With ``target_id=None`` every action on
    ``target_type`` is yielded. Action volume is human-scale, so the scan stays
    small; a dedicated index can replace it if that stops being true.
    """

    cursor = after
    while True:
        stmt = select(ObservationRecord).where(
            ObservationRecord.tenant_id == tenant_id,
            ObservationRecord.source == ANALYST_ACTION_SOURCE,
            ObservationRecord.event_class == EventClass.ANALYST_ACTION.value,
        )
        if cursor is not None:
            stmt = stmt.where(
                or_(
                    ObservationRecord.event_time > cursor.event_time,
                    and_(
                        ObservationRecord.event_time == cursor.event_time,
                        ObservationRecord.observation_id > cursor.observation_id,
                    ),
                )
            )
        batch_size = _HISTORY_SCAN_BATCH
        rows = session.scalars(
            stmt.order_by(ObservationRecord.event_time, ObservationRecord.observation_id).limit(
                batch_size
            )
        ).all()
        for row in rows:
            observation = Observation.model_validate(row.payload_json)
            parsed = target_action_from_observation(observation, target_type)
            if parsed is not None and (target_id is None or parsed[1] == target_id):
                anchor = ObservationPageAnchor(
                    event_time=_aware(row.event_time), observation_id=row.observation_id
                )
                yield anchor, action_from_observation(observation)
        if len(rows) < batch_size:
            return
        last = rows[-1]
        cursor = ObservationPageAnchor(
            event_time=_aware(last.event_time), observation_id=last.observation_id
        )


def list_target_actions(
    session_or_factory: SessionSource,
    *,
    tenant_id: str,
    target_type: ActionTargetType,
    target_id: str,
    after: ObservationPageAnchor | None = None,
    limit: int = 50,
) -> TargetActionPage:
    if not 1 <= limit <= MAX_HISTORY_PAGE_SIZE:
        raise ValueError(f"limit must be between 1 and {MAX_HISTORY_PAGE_SIZE}")
    owned = not isinstance(session_or_factory, Session)
    session = session_or_factory() if owned else session_or_factory
    try:
        found = []
        for entry in iter_target_actions(
            session,
            tenant_id=tenant_id,
            target_type=target_type,
            target_id=target_id,
            after=after,
        ):
            found.append(entry)
            if len(found) > limit:
                break
    finally:
        if owned:
            session.close()
    has_more = len(found) > limit
    page = found[:limit]
    return TargetActionPage(
        items=tuple(action for _, action in page),
        next_anchor=page[-1][0] if has_more else None,
    )


@dataclass(frozen=True, slots=True)
class TriggerDescription:
    """What caused a recorded state change: an ordinary observation or an analyst action."""

    observation_id: str
    occurred_at: datetime
    kind: str
    action_type: str | None = None
    actor_display_name: str | None = None
    target_type: str | None = None
    target_id: str | None = None


def describe_triggers(
    session: Session, *, tenant_id: str, observation_ids: Iterable[str]
) -> dict[str, TriggerDescription]:
    """Describe trigger observations in one query; unknown IDs are omitted."""

    wanted = sorted(set(observation_ids))
    if not wanted:
        return {}
    rows = session.execute(
        select(ObservationRecord.observation_id, ObservationRecord.payload_json).where(
            ObservationRecord.tenant_id == tenant_id,
            ObservationRecord.observation_id.in_(wanted),
        )
    ).all()
    result: dict[str, TriggerDescription] = {}
    for observation_id, payload in rows:
        observation = Observation.model_validate(payload)
        parsed = next(
            (
                (target_type, found)
                for target_type in ActionTargetType
                if (found := target_action_from_observation(observation, target_type)) is not None
            ),
            None,
        )
        if parsed is None:
            result[observation_id] = TriggerDescription(
                observation_id, _aware(observation.event_time), "observation"
            )
            continue
        target_type, (action_type, target_id) = parsed
        result[observation_id] = TriggerDescription(
            observation_id,
            _aware(observation.event_time),
            "analyst_action",
            action_type.value,
            (observation.attributes or {}).get("actor_display_name"),
            target_type.value,
            target_id,
        )
    return result
