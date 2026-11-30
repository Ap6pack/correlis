"""Tenant-scoped administration: projector health and tenant access grants.

Projectors and their configurations are global, but a tenant administrator
only ever sees this tenant's data about them: how many of the tenant's own
observations a projector has not processed yet, and the tenant's own projector
failures. Global ingest sequence values and other tenants' failures are never
returned, because they would reveal other tenants' ingestion volume.

Grant changes are audited in ``operator_grant_events`` and may never leave a
tenant without an administrator held by an enabled operator.
"""

from __future__ import annotations

import uuid
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session, sessionmaker

from .attack_scene_policy import policy_prunes_disputed
from .attack_scene_projection import ATTACK_SCENE_PROJECTOR_NAME
from .collectors import CollectorStatus
from .models import (
    AttackSceneProjectionConfigRecord,
    CollectorAdminEventRecord,
    CollectorAuthEventRecord,
    CollectorCredentialRecord,
    CollectorRecord,
    CorrelationProjectionConfigRecord,
    ObservationIngestEntryRecord,
    ObservationRecord,
    OperatorGrantEventRecord,
    OperatorRecord,
    OperatorTenantGrantRecord,
    ProjectorCheckpointRecord,
    ProjectorFailureRecord,
)
from .operator_repository import OperatorNotFound, OperatorTenantGrantNotFound
from .operators import OperatorRole, OperatorStatus
from .relationship_projection import CORRELATION_PROJECTOR_NAME

BACKLOG_CAP = 10_000


class TenantCollectorNotFound(LookupError):
    """No such collector, or credential of that collector, in this tenant."""


class LastTenantAdministrator(Exception):
    """The change would leave the tenant with no enabled administrator."""


@dataclass(frozen=True, slots=True)
class TenantProjectorStatus:
    name: str
    version: str
    status: str
    last_processed_at: datetime | None
    updated_at: datetime
    tenant_backlog: int
    tenant_backlog_capped: bool
    tenant_active_failures: int
    config: dict[str, Any] | None


@dataclass(frozen=True, slots=True)
class TenantProjectorFailure:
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


@dataclass(frozen=True, slots=True)
class TenantGrant:
    operator_id: str
    display_name: str
    operator_status: str
    role: str
    granted_by: str
    granted_at: datetime
    updated_at: datetime


@dataclass(frozen=True, slots=True)
class GrantEvent:
    event_id: str
    operator_id: str
    action: str
    from_role: str | None
    to_role: str | None
    actor_operator_id: str
    request_id: str | None
    occurred_at: datetime


@dataclass(frozen=True, slots=True)
class TenantCollectorCredential:
    credential_id: str
    name: str
    state: str
    created_at: datetime
    expires_at: datetime | None
    revoked_at: datetime | None
    last_used_at: datetime | None


@dataclass(frozen=True, slots=True)
class TenantCollector:
    collector_id: str
    name: str
    source: str
    status: str
    created_at: datetime
    disabled_at: datetime | None
    last_authenticated_at: datetime | None
    latest_event_time: datetime | None
    auth_failures_24h: int
    credentials: list[TenantCollectorCredential]


@dataclass(frozen=True, slots=True)
class CollectorAdminEvent:
    event_id: str
    collector_id: str
    credential_id: str | None
    action: str
    actor_operator_id: str
    request_id: str | None
    occurred_at: datetime


@dataclass(frozen=True, slots=True)
class GrantActor:
    operator_id: str
    credential_id: str | None
    request_id: str | None


def _config(session: Session, name: str, version: str) -> dict[str, Any] | None:
    if name == CORRELATION_PROJECTOR_NAME:
        row = session.get(
            CorrelationProjectionConfigRecord,
            {"projector_name": name, "projection_version": version},
        )
        if row is None:
            return None
        return {
            "relationship_projection_version": row.relationship_projection_version,
            "ruleset": f"{row.ruleset_name}/{row.ruleset_version}",
        }
    if name == ATTACK_SCENE_PROJECTOR_NAME:
        row = session.get(
            AttackSceneProjectionConfigRecord,
            {"projector_name": name, "projection_version": version},
        )
        if row is None:
            return None
        return {
            "entity_projection_version": row.entity_projection_version,
            "relationship_projection_version": row.relationship_projection_version,
            "correlation_projection_version": row.correlation_projection_version,
            "policy": f"{row.policy_name}/{row.policy_version}",
            "prunes_disputed_relationships": policy_prunes_disputed(row.policy_manifest_json),
        }
    return None


def _aware(value: datetime) -> datetime:
    return value if value.tzinfo is not None else value.replace(tzinfo=UTC)


class TenantAdministration:
    def __init__(
        self,
        session_or_factory: Session | sessionmaker[Session] | Callable[[], Session],
        *,
        now: Callable[[], datetime] | None = None,
    ):
        self._source = session_or_factory
        self._now = now or (lambda: datetime.now(UTC))

    @contextmanager
    def _scope(self) -> Iterator[Session]:
        if isinstance(self._source, Session):
            yield self._source
            return
        session = self._source()
        try:
            yield session
        finally:
            session.close()

    # Projectors -----------------------------------------------------------

    def projector_statuses(
        self, tenant_id: str, *, backlog_cap: int = BACKLOG_CAP
    ) -> list[TenantProjectorStatus]:
        with self._scope() as s:
            checkpoints = s.scalars(
                select(ProjectorCheckpointRecord).order_by(
                    ProjectorCheckpointRecord.projector_name,
                    ProjectorCheckpointRecord.projector_version,
                )
            ).all()
            failures = dict(
                s.execute(
                    select(
                        ProjectorFailureRecord.projector_name
                        + "/"
                        + ProjectorFailureRecord.projector_version,
                        func.count(),
                    )
                    .where(
                        ProjectorFailureRecord.tenant_id == tenant_id,
                        ProjectorFailureRecord.status == "active",
                    )
                    .group_by(
                        ProjectorFailureRecord.projector_name,
                        ProjectorFailureRecord.projector_version,
                    )
                ).all()
            )
            result = []
            for cp in checkpoints:
                pending = s.scalar(
                    select(func.count()).select_from(
                        select(ObservationIngestEntryRecord.ingest_sequence)
                        .where(
                            ObservationIngestEntryRecord.tenant_id == tenant_id,
                            ObservationIngestEntryRecord.ingest_sequence
                            > cp.last_processed_sequence,
                        )
                        .limit(backlog_cap + 1)
                        .subquery()
                    )
                )
                pending = int(pending or 0)
                result.append(
                    TenantProjectorStatus(
                        name=cp.projector_name,
                        version=cp.projector_version,
                        status=cp.status,
                        last_processed_at=cp.last_processed_at,
                        updated_at=cp.updated_at,
                        tenant_backlog=min(pending, backlog_cap),
                        tenant_backlog_capped=pending > backlog_cap,
                        tenant_active_failures=int(
                            failures.get(f"{cp.projector_name}/{cp.projector_version}", 0)
                        ),
                        config=_config(s, cp.projector_name, cp.projector_version),
                    )
                )
            return result

    def failures(
        self, tenant_id: str, *, status: str | None = "active", limit: int = 100
    ) -> list[TenantProjectorFailure]:
        if not 1 <= limit <= 500:
            raise ValueError("limit must be between 1 and 500")
        with self._scope() as s:
            stmt = select(ProjectorFailureRecord).where(
                ProjectorFailureRecord.tenant_id == tenant_id
            )
            if status is not None:
                stmt = stmt.where(ProjectorFailureRecord.status == status)
            rows = s.scalars(
                stmt.order_by(
                    ProjectorFailureRecord.last_failed_at.desc(),
                    ProjectorFailureRecord.observation_id,
                ).limit(limit)
            ).all()
            return [
                TenantProjectorFailure(
                    r.projector_name,
                    r.projector_version,
                    r.observation_id,
                    r.status,
                    int(r.attempt_count),
                    r.error_code,
                    r.error_type,
                    r.safe_message,
                    r.first_failed_at,
                    r.last_failed_at,
                    r.resolved_at,
                )
                for r in rows
            ]

    # Collectors -------------------------------------------------------------

    def collectors(self, tenant_id: str) -> list[TenantCollector]:
        now = self._now()
        since = now - timedelta(hours=24)
        with self._scope() as s:
            collectors = s.scalars(
                select(CollectorRecord)
                .where(CollectorRecord.tenant_id == tenant_id)
                .order_by(CollectorRecord.collector_id)
            ).all()
            credentials: dict[str, list[TenantCollectorCredential]] = {}
            for r in s.scalars(
                select(CollectorCredentialRecord)
                .where(CollectorCredentialRecord.tenant_id == tenant_id)
                .order_by(
                    CollectorCredentialRecord.created_at, CollectorCredentialRecord.credential_id
                )
            ):
                if r.revoked_at is not None:
                    state = "revoked"
                elif r.expires_at is not None and _aware(r.expires_at) <= now:
                    state = "expired"
                else:
                    state = "active"
                credentials.setdefault(r.collector_id, []).append(
                    TenantCollectorCredential(
                        r.credential_id,
                        r.name,
                        state,
                        r.created_at,
                        r.expires_at,
                        r.revoked_at,
                        r.last_used_at,
                    )
                )
            failures = dict(
                s.execute(
                    select(CollectorAuthEventRecord.collector_id, func.count())
                    .where(
                        CollectorAuthEventRecord.tenant_id == tenant_id,
                        CollectorAuthEventRecord.outcome == "rejected",
                        CollectorAuthEventRecord.occurred_at >= since,
                    )
                    .group_by(CollectorAuthEventRecord.collector_id)
                ).all()
            )
            latest: dict[str, datetime | None] = {}
            for source in {c.source for c in collectors}:
                latest[source] = s.scalar(
                    select(func.max(ObservationRecord.event_time)).where(
                        ObservationRecord.tenant_id == tenant_id, ObservationRecord.source == source
                    )
                )
            return [
                TenantCollector(
                    c.collector_id,
                    c.name,
                    c.source,
                    c.status,
                    c.created_at,
                    c.disabled_at,
                    c.last_authenticated_at,
                    latest.get(c.source),
                    int(failures.get(c.collector_id, 0)),
                    credentials.get(c.collector_id, []),
                )
                for c in collectors
            ]

    def _collector_event(
        self, s, tenant_id, collector_id, credential_id, action, actor: GrantActor
    ):
        s.add(
            CollectorAdminEventRecord(
                event_id=str(uuid.uuid4()),
                tenant_id=tenant_id,
                collector_id=collector_id,
                credential_id=credential_id,
                action=action,
                actor_operator_id=actor.operator_id,
                actor_credential_id=actor.credential_id,
                request_id=actor.request_id,
                occurred_at=self._now(),
            )
        )

    def revoke_collector_credential(
        self, tenant_id: str, collector_id: str, credential_id: str, *, actor: GrantActor
    ) -> bool:
        """Revoke one credential; return False if it was already revoked."""

        with self._scope() as s:
            r = s.get(CollectorCredentialRecord, credential_id)
            if r is None or r.tenant_id != tenant_id or r.collector_id != collector_id:
                raise TenantCollectorNotFound(credential_id)
            if r.revoked_at is not None:
                return False
            r.revoked_at = self._now()
            self._collector_event(
                s, tenant_id, collector_id, credential_id, "credential_revoked", actor
            )
            s.commit()
            return True

    def set_collector_enabled(
        self, tenant_id: str, collector_id: str, enabled: bool, *, actor: GrantActor
    ) -> bool:
        """Enable or disable a collector; return False if it was already in that state."""

        target = CollectorStatus.ENABLED.value if enabled else CollectorStatus.DISABLED.value
        with self._scope() as s:
            r = s.get(CollectorRecord, {"tenant_id": tenant_id, "collector_id": collector_id})
            if r is None:
                raise TenantCollectorNotFound(collector_id)
            if r.status == target:
                return False
            now = self._now()
            r.status = target
            r.disabled_at = None if enabled else now
            r.updated_at = now
            self._collector_event(
                s,
                tenant_id,
                collector_id,
                None,
                "collector_enabled" if enabled else "collector_disabled",
                actor,
            )
            s.commit()
            return True

    def collector_events(self, tenant_id: str, *, limit: int = 50) -> list[CollectorAdminEvent]:
        if not 1 <= limit <= 500:
            raise ValueError("limit must be between 1 and 500")
        with self._scope() as s:
            rows = s.scalars(
                select(CollectorAdminEventRecord)
                .where(CollectorAdminEventRecord.tenant_id == tenant_id)
                .order_by(
                    CollectorAdminEventRecord.occurred_at.desc(),
                    CollectorAdminEventRecord.event_id,
                )
                .limit(limit)
            ).all()
            return [
                CollectorAdminEvent(
                    r.event_id,
                    r.collector_id,
                    r.credential_id,
                    r.action,
                    r.actor_operator_id,
                    r.request_id,
                    r.occurred_at,
                )
                for r in rows
            ]

    # Access ---------------------------------------------------------------

    def grants(self, tenant_id: str) -> list[TenantGrant]:
        with self._scope() as s:
            rows = s.execute(
                select(OperatorTenantGrantRecord, OperatorRecord)
                .join(
                    OperatorRecord,
                    OperatorRecord.operator_id == OperatorTenantGrantRecord.operator_id,
                )
                .where(OperatorTenantGrantRecord.tenant_id == tenant_id)
                .order_by(OperatorTenantGrantRecord.operator_id)
            ).all()
            return [
                TenantGrant(
                    g.operator_id,
                    o.display_name,
                    o.status,
                    g.role,
                    g.granted_by,
                    g.granted_at,
                    g.updated_at,
                )
                for g, o in rows
            ]

    def _lock_admins(self, s: Session, tenant_id: str) -> set[str]:
        """Enabled administrators of the tenant, with their grant rows locked."""

        rows = s.execute(
            select(OperatorTenantGrantRecord.operator_id, OperatorRecord.status)
            .join(
                OperatorRecord, OperatorRecord.operator_id == OperatorTenantGrantRecord.operator_id
            )
            .where(
                OperatorTenantGrantRecord.tenant_id == tenant_id,
                OperatorTenantGrantRecord.role == OperatorRole.ADMIN.value,
            )
            .with_for_update(of=OperatorTenantGrantRecord)
        ).all()
        return {oid for oid, status in rows if status == OperatorStatus.ENABLED.value}

    def _record(self, s, tenant_id, operator_id, action, from_role, to_role, actor: GrantActor):
        s.add(
            OperatorGrantEventRecord(
                event_id=str(uuid.uuid4()),
                tenant_id=tenant_id,
                operator_id=operator_id,
                action=action,
                from_role=from_role,
                to_role=to_role,
                actor_operator_id=actor.operator_id,
                actor_credential_id=actor.credential_id,
                request_id=actor.request_id,
                occurred_at=self._now(),
            )
        )

    def set_role(
        self, tenant_id: str, operator_id: str, role: OperatorRole | str, *, actor: GrantActor
    ) -> tuple[TenantGrant, str | None]:
        """Grant or change a role; return the grant and the audited action (None if unchanged)."""

        role = OperatorRole(role)
        with self._scope() as s:
            operator = s.get(OperatorRecord, operator_id)
            if operator is None:
                raise OperatorNotFound(f"operator not found: {operator_id}")
            admins = self._lock_admins(s, tenant_id)
            grant = s.get(
                OperatorTenantGrantRecord, {"operator_id": operator_id, "tenant_id": tenant_id}
            )
            now = self._now()
            action: str | None
            if grant is None:
                grant = OperatorTenantGrantRecord(
                    operator_id=operator_id,
                    tenant_id=tenant_id,
                    role=role.value,
                    granted_by=actor.operator_id,
                    granted_at=now,
                    updated_at=now,
                )
                s.add(grant)
                action, previous = "granted", None
            elif grant.role == role.value:
                action, previous = None, grant.role
            else:
                if role != OperatorRole.ADMIN and admins <= {operator_id}:
                    raise LastTenantAdministrator("the tenant needs another enabled administrator")
                previous = grant.role
                grant.role = role.value
                grant.granted_by = actor.operator_id
                grant.updated_at = now
                action = "role_changed"
            if action is not None:
                self._record(s, tenant_id, operator_id, action, previous, role.value, actor)
            s.commit()
            return (
                TenantGrant(
                    operator_id,
                    operator.display_name,
                    operator.status,
                    grant.role,
                    grant.granted_by,
                    grant.granted_at,
                    grant.updated_at,
                ),
                action,
            )

    def revoke(self, tenant_id: str, operator_id: str, *, actor: GrantActor) -> None:
        with self._scope() as s:
            admins = self._lock_admins(s, tenant_id)
            grant = s.get(
                OperatorTenantGrantRecord, {"operator_id": operator_id, "tenant_id": tenant_id}
            )
            if grant is None:
                raise OperatorTenantGrantNotFound(f"no grant for {operator_id}")
            if grant.role == OperatorRole.ADMIN.value and admins <= {operator_id}:
                raise LastTenantAdministrator("the tenant needs another enabled administrator")
            self._record(s, tenant_id, operator_id, "revoked", grant.role, None, actor)
            s.delete(grant)
            s.commit()

    def events(self, tenant_id: str, *, limit: int = 50) -> list[GrantEvent]:
        if not 1 <= limit <= 500:
            raise ValueError("limit must be between 1 and 500")
        with self._scope() as s:
            rows = s.scalars(
                select(OperatorGrantEventRecord)
                .where(OperatorGrantEventRecord.tenant_id == tenant_id)
                .order_by(
                    OperatorGrantEventRecord.occurred_at.desc(), OperatorGrantEventRecord.event_id
                )
                .limit(limit)
            ).all()
            return [
                GrantEvent(
                    r.event_id,
                    r.operator_id,
                    r.action,
                    r.from_role,
                    r.to_role,
                    r.actor_operator_id,
                    r.request_id,
                    r.occurred_at,
                )
                for r in rows
            ]
