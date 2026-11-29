"""Analyst actions on persistent Attack Scenes.

Actions are immutable facts. Recording one appends an ``analyst_action``
observation through the normal durable ingest path; it never edits a scene
directly. The Attack Scene projector applies state-changing actions when it
reaches that observation, so scene state stays rebuildable from observations.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime

from correlis_schema import (
    ActionTargetType,
    IncidentState,
    Observation,
    OperationalAction,
    OperationalActionType,
)

from .analyst_actions import (
    MAX_DETAIL_ENTRIES,
    MAX_EVIDENCE_REFERENCES,
    MAX_HISTORY_PAGE_SIZE,
    ActionErrors,
    AnalystActionError,
    IdempotencyKeyReused,
    SessionSource,
    TargetActionPage,
    action_from_observation,
    list_target_actions,
    operator_actor_id,
    record_analyst_action,
    target_action_from_observation,
)
from .attack_scene_repository import AttackSceneRepository
from .observation_queries import ObservationPageAnchor
from .operators import OperatorTenantContext
from .repository import ObservationRepository

__all__ = [
    "AnalystActionError",
    "IdempotencyKeyReused",
    "MAX_DETAIL_ENTRIES",
    "MAX_EVIDENCE_REFERENCES",
    "MAX_HISTORY_PAGE_SIZE",
    "action_from_observation",
    "operator_actor_id",
]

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


class SceneActionError(AnalystActionError):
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


def scene_state_after(
    current: IncidentState, action_type: OperationalActionType
) -> SceneStateRule | None:
    """Return the rule that applies ``action_type`` to a scene in ``current`` state, if any."""

    rule = SCENE_STATE_RULES.get(action_type)
    if rule is None or current not in rule.allowed_from:
        return None
    return rule


_SCENE_ERRORS = ActionErrors(
    invalid=SceneActionError,
    evidence_not_found=SceneActionEvidenceNotFound,
    idempotency_key_reused=IdempotencyKeyReused,
)


@dataclass(frozen=True, slots=True)
class RecordedSceneAction:
    action: OperationalAction
    observation: Observation
    scene_state: IncidentState
    pending_state: IncidentState | None
    replayed: bool = False


class AttackSceneActionRecorder:
    def __init__(
        self,
        session_or_factory: SessionSource,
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

        def preflight() -> dict[str, str]:
            scene = self._scenes.get_scene(
                projection_version=projection_version,
                tenant_id=context.tenant_id,
                scene_id=scene_id,
            )
            if scene is None:
                raise SceneNotFound("attack scene not found")
            attributes = {"scene_state_at_request": scene.state.value}
            if action_type in SCENE_STATE_RULES:
                rule = scene_state_after(scene.state, action_type)
                if rule is None:
                    raise SceneActionNotApplicable(
                        f"{action_type.value} cannot be applied to a {scene.state.value} scene",
                        scene.state,
                    )
                attributes["expected_state"] = rule.to_state.value
            return attributes

        recorded = record_analyst_action(
            self._observations,
            context,
            errors=_SCENE_ERRORS,
            operator_display_name=operator_display_name,
            target_type=ActionTargetType.ATTACK_SCENE,
            target_id=scene_id,
            target_key="scene_id",
            action_type=action_type,
            reason=reason,
            evidence_ids=evidence_ids,
            details=details,
            idempotency_key=idempotency_key,
            scope={"projection_version": projection_version},
            preflight=preflight,
            clock=self._clock,
        )
        attributes = recorded.action.attributes
        expected = attributes.get("expected_state")
        return RecordedSceneAction(
            recorded.action,
            recorded.observation,
            IncidentState(attributes["scene_state_at_request"]),
            IncidentState(expected) if expected else None,
            replayed=recorded.replayed,
        )


def scene_action_from_observation(
    observation: Observation,
) -> tuple[OperationalActionType, str] | None:
    """Return ``(action_type, scene_id)`` for a Correlis-recorded scene action, else ``None``."""

    return target_action_from_observation(observation, ActionTargetType.ATTACK_SCENE)


SceneActionPage = TargetActionPage


def list_scene_actions(
    session_or_factory: SessionSource,
    *,
    tenant_id: str,
    scene_id: str,
    after: ObservationPageAnchor | None = None,
    limit: int = 50,
) -> SceneActionPage:
    """List Correlis-recorded actions on a scene, oldest first."""

    return list_target_actions(
        session_or_factory,
        tenant_id=tenant_id,
        target_type=ActionTargetType.ATTACK_SCENE,
        target_id=scene_id,
        after=after,
        limit=limit,
    )
