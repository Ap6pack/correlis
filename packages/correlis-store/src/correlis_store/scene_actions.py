"""Analyst actions on persistent Attack Scenes.

Actions are immutable facts. Recording one appends an ``analyst_action``
observation through the normal durable ingest path; it never edits a scene
directly. The Attack Scene projector applies state-changing actions when it
reaches that observation, so scene state stays rebuildable from observations.
"""

from __future__ import annotations

import hashlib
import json
import re
import uuid
from collections.abc import Callable, Mapping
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
    IncidentState,
    Observation,
    OperationalAction,
    OperationalActionType,
)
from sqlalchemy import and_, or_, select
from sqlalchemy.orm import Session, sessionmaker

from .attack_scene_repository import AttackSceneRepository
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

SCENE_ACTION_TYPES = frozenset(
    {
        OperationalActionType.MARK_CONTAINED,
        OperationalActionType.CLOSE_SCENE,
        OperationalActionType.RECORD_CONTAINMENT_DECISION,
        OperationalActionType.REQUEST_EVIDENCE,
        OperationalActionType.ASSIGN_OWNER,
    }
)
"""Action types accepted on Attack Scenes. Only the first two change scene state."""


@dataclass(frozen=True, slots=True)
class SceneStateRule:
    allowed_from: frozenset[IncidentState]
    to_state: IncidentState
    reason_code: str


SCENE_STATE_RULES: dict[OperationalActionType, SceneStateRule] = {
    OperationalActionType.MARK_CONTAINED: SceneStateRule(
        frozenset({IncidentState.OBSERVED, IncidentState.CONFIRMED}),
        IncidentState.CONTAINED,
        "analyst_marked_contained",
    ),
    OperationalActionType.CLOSE_SCENE: SceneStateRule(
        frozenset({IncidentState.OBSERVED, IncidentState.CONFIRMED, IncidentState.CONTAINED}),
        IncidentState.CLOSED,
        "analyst_closed",
    ),
}


class SceneActionError(Exception):
    code = "scene_action_invalid"


class SceneActionNotAllowed(SceneActionError):
    code = "scene_action_type_not_allowed"


class SceneActionNotApplicable(SceneActionError):
    code = "scene_action_not_applicable"

    def __init__(self, message: str, current_state: IncidentState):
        super().__init__(message)
        self.current_state = current_state


class SceneActionEvidenceNotFound(SceneActionError):
    code = "scene_action_evidence_not_found"


class SceneNotFound(SceneActionError):
    code = "not_found"


class IdempotencyKeyReused(SceneActionError):
    code = "idempotency_key_reused"


def scene_state_after(
    current: IncidentState, action_type: OperationalActionType
) -> SceneStateRule | None:
    """Return the rule that applies ``action_type`` to a scene in ``current`` state, if any."""

    rule = SCENE_STATE_RULES.get(action_type)
    if rule is None or current not in rule.allowed_from:
        return None
    return rule


def operator_actor_id(operator_id: str) -> str:
    return f"identity:operator:{operator_id}"


@dataclass(frozen=True, slots=True)
class RecordedSceneAction:
    action: OperationalAction
    observation: Observation
    scene_state: IncidentState
    pending_state: IncidentState | None
    replayed: bool = False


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


def _request_sha256(
    *,
    action_type: OperationalActionType,
    projection_version: str,
    scene_id: str,
    reason: str,
    evidence_ids: list[str],
    details: dict[str, str],
) -> str:
    payload = {
        "type": action_type.value,
        "projection_version": projection_version,
        "scene_id": scene_id,
        "reason": reason,
        "evidence_ids": evidence_ids,
        "details": details,
    }
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(raw).hexdigest()


def _replay(observation: Observation, request_sha256: str) -> RecordedSceneAction:
    action = action_from_observation(observation)
    if action.attributes.get("request_sha256") != request_sha256:
        raise IdempotencyKeyReused("idempotency key was already used for a different request")
    expected = action.attributes.get("expected_state")
    return RecordedSceneAction(
        action,
        observation,
        IncidentState(action.attributes["scene_state_at_request"]),
        IncidentState(expected) if expected else None,
        replayed=True,
    )


def _clean_details(details: Mapping[str, str] | None) -> dict[str, str]:
    details = dict(details or {})
    if len(details) > MAX_DETAIL_ENTRIES:
        raise SceneActionError(f"at most {MAX_DETAIL_ENTRIES} detail entries are allowed")
    for key, value in details.items():
        if not isinstance(key, str) or not 1 <= len(key) <= MAX_DETAIL_KEY_LENGTH:
            raise SceneActionError("detail keys must be 1-64 characters")
        if not isinstance(value, str) or len(value) > MAX_DETAIL_VALUE_LENGTH:
            raise SceneActionError("detail values must be strings of at most 256 characters")
    return details


class AttackSceneActionRecorder:
    def __init__(
        self,
        session_or_factory: Session | sessionmaker[Session] | Callable[[], Session],
        *,
        clock: Callable[[], datetime] | None = None,
    ):
        self._scenes = AttackSceneRepository(session_or_factory)
        self._observations = ObservationRepository(session_or_factory)
        self._clock = clock or (lambda: datetime.now(UTC))

    def record(
        self,
        context: OperatorTenantContext,
        *,
        operator_display_name: str,
        projection_version: str,
        scene_id: str,
        action_type: OperationalActionType | str,
        reason: str,
        evidence_ids: list[str] | tuple[str, ...] = (),
        details: Mapping[str, str] | None = None,
        idempotency_key: str | None = None,
    ) -> RecordedSceneAction:
        """Validate and append one analyst action on a scene.

        The scene must exist in ``projection_version`` for the context tenant. A
        state-changing action must be valid for the scene's current projected
        state; the projector re-checks the same rule when it applies the action.

        With ``idempotency_key``, the action ID is derived from the tenant, the
        operator, and the key. Repeating the same request returns the original
        action with ``replayed=True``; reusing the key for a different request
        raises :class:`IdempotencyKeyReused`.
        """

        try:
            action_type = OperationalActionType(action_type)
        except ValueError as exc:
            raise SceneActionNotAllowed(f"unknown action type: {action_type}") from exc
        if action_type not in SCENE_ACTION_TYPES:
            raise SceneActionNotAllowed(f"{action_type.value} is not allowed on attack scenes")
        reason = (reason or "").strip()
        if not reason:
            raise SceneActionError("a reason is required")
        details = _clean_details(details)
        evidence_ids = list(dict.fromkeys(evidence_ids))
        if len(evidence_ids) > MAX_EVIDENCE_REFERENCES:
            raise SceneActionError(
                f"at most {MAX_EVIDENCE_REFERENCES} evidence references are allowed"
            )
        request_sha256 = _request_sha256(
            action_type=action_type,
            projection_version=projection_version,
            scene_id=scene_id,
            reason=reason,
            evidence_ids=evidence_ids,
            details=details,
        )
        if idempotency_key is None:
            action_id = str(uuid.uuid4())
        else:
            if not IDEMPOTENCY_KEY_PATTERN.fullmatch(idempotency_key):
                raise SceneActionError("idempotency key must be 1-128 safe characters")
            action_id = str(
                uuid.uuid5(
                    _IDEMPOTENCY_NAMESPACE,
                    f"{context.tenant_id}\x00{context.operator_id}\x00{idempotency_key}",
                )
            )
            existing = self._observations.get(context.tenant_id, f"action:{action_id}")
            if existing is not None:
                return _replay(existing, request_sha256)

        scene = self._scenes.get_scene(
            projection_version=projection_version, tenant_id=context.tenant_id, scene_id=scene_id
        )
        if scene is None:
            raise SceneNotFound("attack scene not found")
        pending_state: IncidentState | None = None
        if action_type in SCENE_STATE_RULES:
            rule = scene_state_after(scene.state, action_type)
            if rule is None:
                raise SceneActionNotApplicable(
                    f"{action_type.value} cannot be applied to a {scene.state.value} scene",
                    scene.state,
                )
            pending_state = rule.to_state

        referenced: list[EvidenceRef] = []
        for evidence_id in evidence_ids:
            evidence = self._observations.get_evidence(context.tenant_id, evidence_id)
            if evidence is None:
                raise SceneActionEvidenceNotFound(f"evidence not found: {evidence_id}")
            referenced.append(evidence)

        now = self._clock()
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
            "projection_version": projection_version,
            "operator_id": context.operator_id,
            "operator_credential_id": context.credential_id,
            "operator_role": context.role.value,
            "scene_state_at_request": scene.state.value,
            "request_sha256": request_sha256,
        }
        if pending_state is not None:
            attributes["expected_state"] = pending_state.value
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
            target=ActionTarget(type=ActionTargetType.ATTACK_SCENE, id=scene_id),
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
            self._observations.put_with_result(observation)
        except ImmutableRecordConflict:
            # A concurrent request with the same idempotency key won the write.
            existing = self._observations.get(context.tenant_id, observation.id)
            if idempotency_key is None or existing is None:
                raise
            return _replay(existing, request_sha256)
        return RecordedSceneAction(action, observation, scene.state, pending_state)


def scene_action_from_observation(
    observation: Observation,
) -> tuple[OperationalActionType, str] | None:
    """Return ``(action_type, scene_id)`` for a Correlis-recorded scene action, else ``None``.

    Only observations written by :class:`AttackSceneActionRecorder` qualify: the
    reserved source, the analyst-action event class, an analyst actor, and an
    Attack Scene target are all required.
    """

    if (
        getattr(observation, "event_class", None) != EventClass.ANALYST_ACTION
        or getattr(observation, "source", None) != ANALYST_ACTION_SOURCE
    ):
        return None
    attributes = getattr(observation, "attributes", None) or {}
    target = attributes.get("target")
    if not isinstance(target, dict) or target.get("type") != ActionTargetType.ATTACK_SCENE.value:
        return None
    if attributes.get("actor_kind") != ActionActorKind.ANALYST.value:
        return None
    try:
        action_type = OperationalActionType(attributes.get("action_type"))
    except ValueError:
        return None
    scene_id = target.get("id")
    if not isinstance(scene_id, str) or not scene_id:
        return None
    return action_type, scene_id


@dataclass(frozen=True, slots=True)
class SceneActionPage:
    items: tuple[OperationalAction, ...]
    next_anchor: ObservationPageAnchor | None


def _aware(value: datetime) -> datetime:
    return value if value.tzinfo is not None else value.replace(tzinfo=UTC)


def list_scene_actions(
    session_or_factory: Session | sessionmaker[Session] | Callable[[], Session],
    *,
    tenant_id: str,
    scene_id: str,
    after: ObservationPageAnchor | None = None,
    limit: int = 50,
) -> SceneActionPage:
    """List Correlis-recorded actions on a scene, oldest first.

    Scans the tenant's ``correlis.action`` observations in ``(event_time,
    observation_id)`` order and keeps those that target ``scene_id``. Action
    volume is human-scale, so the scan stays small; a dedicated index can replace
    it if that stops being true.
    """

    if not 1 <= limit <= MAX_HISTORY_PAGE_SIZE:
        raise ValueError(f"limit must be between 1 and {MAX_HISTORY_PAGE_SIZE}")
    session_cm = (
        _borrowed(session_or_factory)
        if isinstance(session_or_factory, Session)
        else _owned(session_or_factory)
    )
    found: list[tuple[ObservationPageAnchor, OperationalAction]] = []
    cursor = after
    with session_cm as session:
        while len(found) <= limit:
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
            rows = session.scalars(
                stmt.order_by(ObservationRecord.event_time, ObservationRecord.observation_id).limit(
                    _HISTORY_SCAN_BATCH
                )
            ).all()
            for row in rows:
                observation = Observation.model_validate(row.payload_json)
                parsed = scene_action_from_observation(observation)
                if parsed is not None and parsed[1] == scene_id:
                    anchor = ObservationPageAnchor(
                        event_time=_aware(row.event_time), observation_id=row.observation_id
                    )
                    found.append((anchor, action_from_observation(observation)))
                    if len(found) > limit:
                        break
            if len(rows) < _HISTORY_SCAN_BATCH:
                break
            last = rows[-1]
            cursor = ObservationPageAnchor(
                event_time=_aware(last.event_time), observation_id=last.observation_id
            )
    has_more = len(found) > limit
    page = found[:limit]
    return SceneActionPage(
        items=tuple(action for _, action in page),
        next_anchor=page[-1][0] if has_more else None,
    )


class _borrowed:
    def __init__(self, session: Session):
        self._session = session

    def __enter__(self) -> Session:
        return self._session

    def __exit__(self, *exc) -> None:
        return None


class _owned:
    def __init__(self, factory: Callable[[], Session]):
        self._factory = factory
        self._session: Session | None = None

    def __enter__(self) -> Session:
        self._session = self._factory()
        return self._session

    def __exit__(self, *exc) -> None:
        if self._session is not None:
            self._session.close()
