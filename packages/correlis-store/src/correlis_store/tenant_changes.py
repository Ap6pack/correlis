"""Cheap change detection for a tenant's operator-facing read models.

The operator event stream polls this feed to tell browsers *what* changed so
they can refetch, never to carry the changed data itself:

* Analyst actions are immutable observations, so they are found by durable
  ingest sequence. Sequence allocation is serialized with commit, so no lower
  sequence can become visible after a higher one and a sequence position is a
  safe cursor.
* Attack Scenes are mutable projection rows stamped with ``updated_at`` by the
  projector. A timestamp is not a safe cursor on its own (a long transaction can
  commit an older timestamp late, and writer clocks may differ), so callers
  re-read an overlap window and de-duplicate by ``(scene, updated_at)``.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from correlis_ontology import ANALYST_ACTION_SOURCE
from correlis_schema import ActionTargetType, Observation
from sqlalchemy import func, select
from sqlalchemy.orm import Session, sessionmaker

from .analyst_actions import target_action_from_observation
from .models import AttackSceneRecord, ObservationIngestEntryRecord, ObservationRecord

WATCHED_ACTION_TARGETS = (ActionTargetType.ATTACK_SCENE, ActionTargetType.RELATIONSHIP)


@dataclass(frozen=True, slots=True)
class SceneChange:
    projection_version: str
    scene_id: str
    state: str
    updated_at: datetime


@dataclass(frozen=True, slots=True)
class ActionChange:
    target_type: str
    target_id: str
    action_type: str


@dataclass(frozen=True, slots=True)
class ActionChangePage:
    actions: list[ActionChange]
    position: int
    truncated: bool


def _aware(value: datetime) -> datetime:
    return value if value.tzinfo is not None else value.replace(tzinfo=UTC)


class TenantChangeFeed:
    def __init__(self, session_factory: sessionmaker[Session] | Callable[[], Session]):
        self._session_factory = session_factory

    def ingest_position(self, tenant_id: str) -> int:
        """Highest committed ingest sequence for the tenant (0 when empty)."""

        with self._session_factory() as s:
            value = s.scalar(
                select(func.max(ObservationIngestEntryRecord.ingest_sequence)).where(
                    ObservationIngestEntryRecord.tenant_id == tenant_id
                )
            )
            return int(value or 0)

    def actions_after(self, tenant_id: str, after: int, *, limit: int) -> ActionChangePage:
        """Analyst actions on scenes and relationships ingested after ``after``.

        The returned position is the tenant's ingest high-water mark when the
        page is complete, so ordinary observations are never rescanned.
        """

        with self._session_factory() as s:
            high = s.scalar(
                select(func.max(ObservationIngestEntryRecord.ingest_sequence)).where(
                    ObservationIngestEntryRecord.tenant_id == tenant_id
                )
            )
            high = int(high or 0)
            if high <= after:
                return ActionChangePage([], max(after, high), False)
            rows = s.execute(
                select(ObservationIngestEntryRecord.ingest_sequence, ObservationRecord.payload_json)
                .join(
                    ObservationRecord,
                    (ObservationRecord.tenant_id == ObservationIngestEntryRecord.tenant_id)
                    & (
                        ObservationRecord.observation_id
                        == ObservationIngestEntryRecord.observation_id
                    ),
                )
                .where(
                    ObservationIngestEntryRecord.tenant_id == tenant_id,
                    ObservationIngestEntryRecord.ingest_sequence > after,
                    ObservationIngestEntryRecord.ingest_sequence <= high,
                    ObservationRecord.source == ANALYST_ACTION_SOURCE,
                )
                .order_by(ObservationIngestEntryRecord.ingest_sequence)
                .limit(limit + 1)
            ).all()
        truncated = len(rows) > limit
        actions: list[ActionChange] = []
        for _, payload in rows[:limit]:
            observation = Observation.model_validate(payload)
            for target_type in WATCHED_ACTION_TARGETS:
                parsed = target_action_from_observation(observation, target_type)
                if parsed is not None:
                    actions.append(ActionChange(target_type.value, parsed[1], parsed[0].value))
        return ActionChangePage(actions, high, truncated)

    def latest_scene_update(self, tenant_id: str) -> datetime | None:
        with self._session_factory() as s:
            value = s.scalar(
                select(func.max(AttackSceneRecord.updated_at)).where(
                    AttackSceneRecord.tenant_id == tenant_id
                )
            )
            return _aware(value) if value is not None else None

    def scenes_updated_since(
        self, tenant_id: str, since: datetime, *, limit: int
    ) -> list[SceneChange]:
        """Scenes (all projection versions) with ``updated_at >= since``, oldest first."""

        with self._session_factory() as s:
            rows = s.execute(
                select(
                    AttackSceneRecord.projection_version,
                    AttackSceneRecord.scene_id,
                    AttackSceneRecord.state,
                    AttackSceneRecord.updated_at,
                )
                .where(
                    AttackSceneRecord.tenant_id == tenant_id, AttackSceneRecord.updated_at >= since
                )
                .order_by(AttackSceneRecord.updated_at, AttackSceneRecord.scene_id)
                .limit(limit)
            ).all()
        return [SceneChange(v, sid, state, _aware(ts)) for v, sid, state, ts in rows]


class SceneChangeTracker:
    """De-duplicates scene changes read through an overlapping time window."""

    def __init__(self, *, overlap: timedelta, watermark: datetime | None):
        self.overlap = overlap
        self.watermark = watermark or datetime.now(UTC)
        self._marks: dict[tuple[str, str], datetime] = {}

    @property
    def since(self) -> datetime:
        return self.watermark - self.overlap

    def prime(self, rows: list[SceneChange]) -> None:
        for row in rows:
            self._marks[(row.projection_version, row.scene_id)] = row.updated_at

    def accept(self, rows: list[SceneChange]) -> list[SceneChange]:
        fresh = []
        for row in rows:
            key = (row.projection_version, row.scene_id)
            if self._marks.get(key) != row.updated_at:
                self._marks[key] = row.updated_at
                fresh.append(row)
            if row.updated_at > self.watermark:
                self.watermark = row.updated_at
        floor = self.since
        self._marks = {k: v for k, v in self._marks.items() if v >= floor}
        return fresh
