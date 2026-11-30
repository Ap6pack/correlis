from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    Float,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    SmallInteger,
    String,
    Text,
    UniqueConstraint,
    event,
    func,
    insert,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column
from sqlalchemy.types import JSON

json_type = JSON().with_variant(JSONB, "postgresql")


class Base(DeclarativeBase):
    pass


_INCIDENT_STATES = "'potential', 'observed', 'confirmed', 'contained', 'closed'"


class ObservationRecord(Base):
    __tablename__ = "observations"

    tenant_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    observation_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    event_time: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    ingest_time: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    source: Mapped[str] = mapped_column(String(128), nullable=False)
    sensor_id: Mapped[str] = mapped_column(String(256), nullable=False)
    event_class: Mapped[str] = mapped_column(String(128), nullable=False)
    activity: Mapped[str] = mapped_column(String(128), nullable=False)
    severity: Mapped[str] = mapped_column(String(64), nullable=False)
    confidence: Mapped[float] = mapped_column(Float, nullable=False)
    payload_json: Mapped[dict[str, Any]] = mapped_column(json_type, nullable=False)
    payload_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    inserted_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    __table_args__ = (
        Index("ix_observations_tenant_event_time", "tenant_id", "event_time"),
        Index("ix_observations_tenant_source_event_time", "tenant_id", "source", "event_time"),
        Index(
            "ix_observations_tenant_event_class_event_time",
            "tenant_id",
            "event_class",
            "event_time",
        ),
    )


class ObservationIngestSequenceStateRecord(Base):
    __tablename__ = "observation_ingest_sequence_state"

    singleton_id: Mapped[int] = mapped_column(SmallInteger, primary_key=True, autoincrement=False)
    last_sequence: Mapped[int] = mapped_column(
        BigInteger, nullable=False, default=0, server_default="0"
    )

    __table_args__ = (
        CheckConstraint("singleton_id = 1", name="ck_observation_ingest_sequence_state_singleton"),
        CheckConstraint(
            "last_sequence >= 0", name="ck_observation_ingest_sequence_state_nonnegative"
        ),
    )


@event.listens_for(ObservationIngestSequenceStateRecord.__table__, "after_create")
def _insert_initial_observation_ingest_sequence_state(target, connection, **kw):
    connection.execute(insert(target).values(singleton_id=1, last_sequence=0))


class ObservationIngestEntryRecord(Base):
    __tablename__ = "observation_ingest_entries"

    ingest_sequence: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=False)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False)
    observation_id: Mapped[str] = mapped_column(String(128), nullable=False)
    inserted_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    __table_args__ = (
        UniqueConstraint(
            "tenant_id", "observation_id", name="uq_observation_ingest_entries_observation"
        ),
        ForeignKeyConstraint(
            ["tenant_id", "observation_id"],
            ["observations.tenant_id", "observations.observation_id"],
        ),
        Index("ix_observation_ingest_entries_tenant_sequence", "tenant_id", "ingest_sequence"),
    )


class ProjectorCheckpointRecord(Base):
    __tablename__ = "projector_checkpoints"

    projector_name: Mapped[str] = mapped_column(String(128), primary_key=True)
    projector_version: Mapped[str] = mapped_column(String(64), primary_key=True)
    last_processed_sequence: Mapped[int] = mapped_column(
        BigInteger, nullable=False, default=0, server_default="0"
    )
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    last_failure_sequence: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_processed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    __table_args__ = (
        CheckConstraint(
            "last_processed_sequence >= 0", name="ck_projector_checkpoints_sequence_nonnegative"
        ),
        CheckConstraint(
            "status IN ('idle', 'failed', 'paused')", name="ck_projector_checkpoints_status"
        ),
        CheckConstraint(
            "((status = 'failed' AND last_failure_sequence IS NOT NULL "
            "AND last_failure_sequence > last_processed_sequence) OR "
            "(status <> 'failed' AND last_failure_sequence IS NULL))",
            name="ck_projector_checkpoints_failure_state",
        ),
    )


class CorrelationProjectionConfigRecord(Base):
    __tablename__ = "correlation_projection_configs"

    projector_name: Mapped[str] = mapped_column(String(128), primary_key=True)
    projection_version: Mapped[str] = mapped_column(String(64), primary_key=True)
    relationship_projector_name: Mapped[str] = mapped_column(String(128), nullable=False)
    relationship_projection_version: Mapped[str] = mapped_column(String(64), nullable=False)
    ruleset_name: Mapped[str] = mapped_column(String(128), nullable=False)
    ruleset_version: Mapped[str] = mapped_column(String(64), nullable=False)
    rule_manifest_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    rule_manifest_json: Mapped[dict[str, Any]] = mapped_column(json_type, nullable=False)
    ontology_name: Mapped[str] = mapped_column(String(128), nullable=False)
    ontology_version: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    __table_args__ = (
        CheckConstraint(
            "projector_name = 'correlation-projection'",
            name="ck_correlation_projection_configs_projector_name",
        ),
        CheckConstraint(
            "relationship_projector_name = 'relationship-projection'",
            name="ck_correlation_projection_configs_relationship_projector",
        ),
        CheckConstraint(
            "length(rule_manifest_sha256) = 64",
            name="ck_correlation_projection_configs_manifest_hash",
        ),
        ForeignKeyConstraint(
            ["projector_name", "projection_version"],
            ["projector_checkpoints.projector_name", "projector_checkpoints.projector_version"],
        ),
        ForeignKeyConstraint(
            ["relationship_projector_name", "relationship_projection_version"],
            ["projector_checkpoints.projector_name", "projector_checkpoints.projector_version"],
        ),
        UniqueConstraint(
            "relationship_projector_name",
            "relationship_projection_version",
            name="uq_correlation_projection_configs_relationship_graph",
        ),
    )


class AttackSceneProjectionConfigRecord(Base):
    __tablename__ = "attack_scene_projection_configs"
    projector_name: Mapped[str] = mapped_column(String(128), primary_key=True)
    projection_version: Mapped[str] = mapped_column(String(64), primary_key=True)
    entity_projector_name: Mapped[str] = mapped_column(String(128), nullable=False)
    entity_projection_version: Mapped[str] = mapped_column(String(64), nullable=False)
    relationship_projector_name: Mapped[str] = mapped_column(String(128), nullable=False)
    relationship_projection_version: Mapped[str] = mapped_column(String(64), nullable=False)
    correlation_projector_name: Mapped[str] = mapped_column(String(128), nullable=False)
    correlation_projection_version: Mapped[str] = mapped_column(String(64), nullable=False)
    policy_name: Mapped[str] = mapped_column(String(128), nullable=False)
    policy_version: Mapped[str] = mapped_column(String(64), nullable=False)
    policy_manifest_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    policy_manifest_json: Mapped[dict[str, Any]] = mapped_column(json_type, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    __table_args__ = (
        CheckConstraint(
            "projector_name = 'attack-scene-projection'", name="ck_attack_scene_configs_projector"
        ),
        CheckConstraint(
            "entity_projector_name = 'entity-projection'",
            name="ck_attack_scene_configs_entity_projector",
        ),
        CheckConstraint(
            "relationship_projector_name = 'relationship-projection'",
            name="ck_attack_scene_configs_relationship_projector",
        ),
        CheckConstraint(
            "correlation_projector_name = 'correlation-projection'",
            name="ck_attack_scene_configs_correlation_projector",
        ),
        CheckConstraint(
            "length(policy_manifest_sha256) = 64", name="ck_attack_scene_configs_manifest_hash"
        ),
        CheckConstraint(
            "length(trim(policy_name)) > 0", name="ck_attack_scene_configs_policy_name"
        ),
        CheckConstraint(
            "length(trim(policy_version)) > 0", name="ck_attack_scene_configs_policy_version"
        ),
        ForeignKeyConstraint(
            ["projector_name", "projection_version"],
            ["projector_checkpoints.projector_name", "projector_checkpoints.projector_version"],
        ),
        ForeignKeyConstraint(
            ["entity_projector_name", "entity_projection_version"],
            ["projector_checkpoints.projector_name", "projector_checkpoints.projector_version"],
        ),
        ForeignKeyConstraint(
            ["relationship_projector_name", "relationship_projection_version"],
            ["projector_checkpoints.projector_name", "projector_checkpoints.projector_version"],
        ),
        ForeignKeyConstraint(
            ["correlation_projector_name", "correlation_projection_version"],
            [
                "correlation_projection_configs.projector_name",
                "correlation_projection_configs.projection_version",
            ],
        ),
    )


class ProjectorFailureRecord(Base):
    __tablename__ = "projector_failures"

    projector_name: Mapped[str] = mapped_column(String(128), primary_key=True)
    projector_version: Mapped[str] = mapped_column(String(64), primary_key=True)
    ingest_sequence: Mapped[int] = mapped_column(
        BigInteger,
        ForeignKey("observation_ingest_entries.ingest_sequence"),
        primary_key=True,
        autoincrement=False,
    )
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False)
    observation_id: Mapped[str] = mapped_column(String(128), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    attempt_count: Mapped[int] = mapped_column(nullable=False)
    error_code: Mapped[str] = mapped_column(String(64), nullable=False)
    error_type: Mapped[str] = mapped_column(String(256), nullable=False)
    safe_message: Mapped[str] = mapped_column(String(2048), nullable=False)
    first_failed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_failed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        ForeignKeyConstraint(
            ["projector_name", "projector_version"],
            ["projector_checkpoints.projector_name", "projector_checkpoints.projector_version"],
        ),
        ForeignKeyConstraint(
            ["tenant_id", "observation_id"],
            ["observations.tenant_id", "observations.observation_id"],
        ),
        CheckConstraint("status IN ('active', 'resolved')", name="ck_projector_failures_status"),
        CheckConstraint("attempt_count >= 1", name="ck_projector_failures_attempt_count"),
        CheckConstraint("error_code GLOB '[a-z0-9_]*'", name="ck_projector_failures_error_code"),
        CheckConstraint(
            "((status = 'active' AND resolved_at IS NULL) OR "
            "(status = 'resolved' AND resolved_at IS NOT NULL))",
            name="ck_projector_failures_resolved_state",
        ),
        Index(
            "ix_projector_failures_projector_status_last_failed",
            "projector_name",
            "projector_version",
            "status",
            "last_failed_at",
        ),
        Index("ix_projector_failures_status_last_failed", "status", "last_failed_at"),
        Index("ix_projector_failures_ingest_sequence", "ingest_sequence"),
    )


class EvidenceRefRecord(Base):
    __tablename__ = "evidence_refs"

    tenant_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    evidence_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    evidence_type: Mapped[str] = mapped_column(String(128), nullable=False)
    source: Mapped[str] = mapped_column(String(128), nullable=False)
    locator: Mapped[str] = mapped_column(Text, nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    collected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    payload_json: Mapped[dict[str, Any]] = mapped_column(json_type, nullable=False)
    payload_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    inserted_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    __table_args__ = (Index("ix_evidence_refs_tenant_sha256", "tenant_id", "sha256"),)


class ObservationEvidenceRecord(Base):
    __tablename__ = "observation_evidence"

    tenant_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    observation_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    evidence_id: Mapped[str] = mapped_column(String(128), primary_key=True)

    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_id", "observation_id"],
            ["observations.tenant_id", "observations.observation_id"],
        ),
        ForeignKeyConstraint(
            ["tenant_id", "evidence_id"],
            ["evidence_refs.tenant_id", "evidence_refs.evidence_id"],
        ),
    )


class CollectorRecord(Base):
    __tablename__ = "collectors"

    tenant_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    collector_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    name: Mapped[str] = mapped_column(String(256), nullable=False)
    source: Mapped[str] = mapped_column(String(128), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    metadata_json: Mapped[dict[str, Any]] = mapped_column(json_type, nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    disabled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_authenticated_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    __table_args__ = (
        Index("ix_collectors_tenant_status", "tenant_id", "status"),
        Index("ix_collectors_tenant_source", "tenant_id", "source"),
    )


class CollectorCredentialRecord(Base):
    __tablename__ = "collector_credentials"

    credential_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False)
    collector_id: Mapped[str] = mapped_column(String(128), nullable=False)
    name: Mapped[str] = mapped_column(String(256), nullable=False)
    token_version: Mapped[str] = mapped_column(String(16), nullable=False)
    secret_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_id", "collector_id"], ["collectors.tenant_id", "collectors.collector_id"]
        ),
        Index("ix_collector_credentials_tenant_collector", "tenant_id", "collector_id"),
        Index(
            "ix_collector_credentials_tenant_collector_revoked",
            "tenant_id",
            "collector_id",
            "revoked_at",
        ),
        Index("ix_collector_credentials_expires_at", "expires_at"),
    )


class CollectorAuthEventRecord(Base):
    __tablename__ = "collector_auth_events"

    event_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    outcome: Mapped[str] = mapped_column(String(32), nullable=False)
    reason_code: Mapped[str] = mapped_column(String(64), nullable=False)
    tenant_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    collector_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    credential_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    request_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    request_method: Mapped[str] = mapped_column(String(16), nullable=False)
    request_path: Mapped[str] = mapped_column(String(2048), nullable=False)

    __table_args__ = (
        Index("ix_collector_auth_events_occurred_at", "occurred_at"),
        Index("ix_collector_auth_events_tenant_occurred", "tenant_id", "occurred_at"),
        Index(
            "ix_collector_auth_events_tenant_collector_occurred",
            "tenant_id",
            "collector_id",
            "occurred_at",
        ),
        Index("ix_collector_auth_events_outcome_occurred", "outcome", "occurred_at"),
    )


class OperatorRecord(Base):
    __tablename__ = "operators"

    operator_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    display_name: Mapped[str] = mapped_column(String(256), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    disabled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_authenticated_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    __table_args__ = (
        CheckConstraint("status IN ('enabled', 'disabled')", name="ck_operators_status"),
    )


class CollectorAdminEventRecord(Base):
    """Immutable audit of collector changes made through the tenant admin API."""

    __tablename__ = "collector_admin_events"

    event_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False)
    collector_id: Mapped[str] = mapped_column(String(128), nullable=False)
    credential_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    action: Mapped[str] = mapped_column(String(32), nullable=False)
    actor_operator_id: Mapped[str] = mapped_column(String(128), nullable=False)
    actor_credential_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    request_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    __table_args__ = (
        CheckConstraint(
            "action IN ('credential_revoked', 'collector_disabled', 'collector_enabled')",
            name="ck_collector_admin_events_action",
        ),
        Index("ix_collector_admin_events_tenant_time", "tenant_id", "occurred_at"),
    )


class OperatorGrantEventRecord(Base):
    """Immutable audit of tenant grant changes made through the admin API."""

    __tablename__ = "operator_grant_events"

    event_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False)
    operator_id: Mapped[str] = mapped_column(String(128), nullable=False)
    action: Mapped[str] = mapped_column(String(32), nullable=False)
    from_role: Mapped[str | None] = mapped_column(String(32), nullable=True)
    to_role: Mapped[str | None] = mapped_column(String(32), nullable=True)
    actor_operator_id: Mapped[str] = mapped_column(String(128), nullable=False)
    actor_credential_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    request_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    __table_args__ = (
        CheckConstraint(
            "action IN ('granted', 'role_changed', 'revoked')",
            name="ck_operator_grant_events_action",
        ),
        Index("ix_operator_grant_events_tenant_time", "tenant_id", "occurred_at"),
    )


class OperatorTenantGrantRecord(Base):
    __tablename__ = "operator_tenant_grants"

    operator_id: Mapped[str] = mapped_column(
        String(128), ForeignKey("operators.operator_id"), primary_key=True
    )
    tenant_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    role: Mapped[str] = mapped_column(String(32), nullable=False)
    granted_by: Mapped[str] = mapped_column(String(128), nullable=False)
    granted_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    __table_args__ = (
        CheckConstraint(
            "role IN ('viewer', 'analyst', 'admin')", name="ck_operator_tenant_grants_role"
        ),
        Index("ix_operator_tenant_grants_tenant", "tenant_id", "operator_id"),
    )


class OperatorCredentialRecord(Base):
    __tablename__ = "operator_credentials"

    credential_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    operator_id: Mapped[str] = mapped_column(
        String(128), ForeignKey("operators.operator_id"), nullable=False
    )
    name: Mapped[str] = mapped_column(String(256), nullable=False)
    token_version: Mapped[str] = mapped_column(String(16), nullable=False)
    secret_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        Index("ix_operator_credentials_operator", "operator_id"),
        Index("ix_operator_credentials_expires_at", "expires_at"),
    )


class OperatorAuthEventRecord(Base):
    __tablename__ = "operator_auth_events"

    event_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    event_kind: Mapped[str] = mapped_column(String(32), nullable=False)
    outcome: Mapped[str] = mapped_column(String(32), nullable=False)
    reason_code: Mapped[str] = mapped_column(String(64), nullable=False)
    operator_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    credential_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    tenant_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    required_role: Mapped[str | None] = mapped_column(String(32), nullable=True)
    request_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    request_method: Mapped[str] = mapped_column(String(16), nullable=False)
    request_path: Mapped[str] = mapped_column(String(2048), nullable=False)

    __table_args__ = (
        Index("ix_operator_auth_events_occurred_at", "occurred_at"),
        Index("ix_operator_auth_events_operator_occurred", "operator_id", "occurred_at"),
        Index("ix_operator_auth_events_tenant_occurred", "tenant_id", "occurred_at"),
        Index("ix_operator_auth_events_outcome_occurred", "outcome", "occurred_at"),
    )


class OperatorOidcIdentityRecord(Base):
    __tablename__ = "operator_oidc_identities"

    issuer: Mapped[str] = mapped_column(String(512), primary_key=True)
    subject: Mapped[str] = mapped_column(String(256), primary_key=True)
    operator_id: Mapped[str] = mapped_column(
        String(128), ForeignKey("operators.operator_id"), nullable=False
    )
    linked_by: Mapped[str] = mapped_column(String(128), nullable=False)
    linked_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    __table_args__ = (Index("ix_operator_oidc_identities_operator", "operator_id"),)


class OperatorSessionRecord(Base):
    __tablename__ = "operator_sessions"

    session_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    operator_id: Mapped[str] = mapped_column(
        String(128), ForeignKey("operators.operator_id"), nullable=False
    )
    token_version: Mapped[str] = mapped_column(String(16), nullable=False)
    secret_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    oidc_issuer: Mapped[str | None] = mapped_column(String(512), nullable=True)
    oidc_subject: Mapped[str | None] = mapped_column(String(256), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        Index("ix_operator_sessions_operator", "operator_id"),
        Index("ix_operator_sessions_expires_at", "expires_at"),
    )


class EvidenceContentRecord(Base):
    __tablename__ = "evidence_contents"

    tenant_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    sha256: Mapped[str] = mapped_column(String(64), primary_key=True)
    size_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False)
    media_type: Mapped[str] = mapped_column(String(128), nullable=False)
    collector_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    stored_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    __table_args__ = (CheckConstraint("size_bytes >= 0", name="ck_evidence_contents_size"),)


class EvidenceContentAccessRecord(Base):
    __tablename__ = "evidence_content_access_events"

    event_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False)
    evidence_id: Mapped[str] = mapped_column(String(128), nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    operator_id: Mapped[str] = mapped_column(String(128), nullable=False)
    credential_id: Mapped[str] = mapped_column(String(36), nullable=False)
    request_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    accessed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    __table_args__ = (
        Index("ix_evidence_content_access_tenant_time", "tenant_id", "accessed_at"),
        Index("ix_evidence_content_access_evidence", "tenant_id", "evidence_id"),
    )


class EntityRecord(Base):
    __tablename__ = "entities"

    projection_version: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    entity_id: Mapped[str] = mapped_column(String(256), primary_key=True)
    canonical_key: Mapped[str] = mapped_column(String(64), nullable=False)
    entity_type: Mapped[str] = mapped_column(String(64), nullable=False)
    label: Mapped[str] = mapped_column(String(256), nullable=False)
    attributes_json: Mapped[dict[str, Any]] = mapped_column(json_type, nullable=False)
    ontology_name: Mapped[str] = mapped_column(String(128), nullable=False)
    ontology_version: Mapped[str] = mapped_column(String(64), nullable=False)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    first_ingest_sequence: Mapped[int] = mapped_column(BigInteger, nullable=False)
    last_ingest_sequence: Mapped[int] = mapped_column(BigInteger, nullable=False)
    latest_claim_event_time: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    latest_claim_ingest_sequence: Mapped[int] = mapped_column(BigInteger, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    __table_args__ = (
        CheckConstraint("length(canonical_key) = 64", name="ck_entities_canonical_key_length"),
        CheckConstraint("first_ingest_sequence >= 1", name="ck_entities_first_sequence_positive"),
        CheckConstraint(
            "last_ingest_sequence >= first_ingest_sequence", name="ck_entities_sequence_order"
        ),
        CheckConstraint(
            "latest_claim_ingest_sequence >= first_ingest_sequence",
            name="ck_entities_latest_sequence_min",
        ),
        CheckConstraint(
            "latest_claim_ingest_sequence <= last_ingest_sequence",
            name="ck_entities_latest_sequence_max",
        ),
        CheckConstraint("first_seen <= last_seen", name="ck_entities_seen_order"),
        CheckConstraint(
            "latest_claim_event_time <= last_seen", name="ck_entities_latest_claim_seen"
        ),
        UniqueConstraint(
            "projection_version",
            "tenant_id",
            "canonical_key",
            name="uq_entities_projection_tenant_canonical_key",
        ),
        Index(
            "ix_entities_projection_tenant_type_id",
            "projection_version",
            "tenant_id",
            "entity_type",
            "entity_id",
        ),
        Index(
            "ix_entities_projection_tenant_last_seen",
            "projection_version",
            "tenant_id",
            "last_seen",
        ),
        Index(
            "ix_entities_projection_tenant_canonical_key",
            "projection_version",
            "tenant_id",
            "canonical_key",
        ),
    )


class EntityObservationRecord(Base):
    __tablename__ = "entity_observations"

    projection_version: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    entity_id: Mapped[str] = mapped_column(String(256), primary_key=True)
    observation_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    role: Mapped[str] = mapped_column(String(16), primary_key=True)
    ingest_sequence: Mapped[int] = mapped_column(
        BigInteger, ForeignKey("observation_ingest_entries.ingest_sequence"), nullable=False
    )
    event_time: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    __table_args__ = (
        ForeignKeyConstraint(
            ["projection_version", "tenant_id", "entity_id"],
            ["entities.projection_version", "entities.tenant_id", "entities.entity_id"],
        ),
        ForeignKeyConstraint(
            ["tenant_id", "observation_id"],
            ["observations.tenant_id", "observations.observation_id"],
        ),
        CheckConstraint("role IN ('subject', 'object')", name="ck_entity_observations_role"),
        Index(
            "ix_entity_observations_entity_sequence",
            "projection_version",
            "tenant_id",
            "entity_id",
            "ingest_sequence",
        ),
        Index(
            "ix_entity_observations_observation",
            "projection_version",
            "tenant_id",
            "observation_id",
        ),
        Index(
            "ix_entity_observations_sequence", "projection_version", "tenant_id", "ingest_sequence"
        ),
    )


class EntityEvidenceRecord(Base):
    __tablename__ = "entity_evidence"

    projection_version: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    entity_id: Mapped[str] = mapped_column(String(256), primary_key=True)
    evidence_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    first_ingest_sequence: Mapped[int] = mapped_column(BigInteger, nullable=False)
    last_ingest_sequence: Mapped[int] = mapped_column(BigInteger, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    __table_args__ = (
        ForeignKeyConstraint(
            ["projection_version", "tenant_id", "entity_id"],
            ["entities.projection_version", "entities.tenant_id", "entities.entity_id"],
        ),
        ForeignKeyConstraint(
            ["tenant_id", "evidence_id"], ["evidence_refs.tenant_id", "evidence_refs.evidence_id"]
        ),
        CheckConstraint("first_seen <= last_seen", name="ck_entity_evidence_seen_order"),
        CheckConstraint(
            "first_ingest_sequence >= 1", name="ck_entity_evidence_first_sequence_positive"
        ),
        CheckConstraint(
            "last_ingest_sequence >= first_ingest_sequence",
            name="ck_entity_evidence_sequence_order",
        ),
        Index("ix_entity_evidence_entity", "projection_version", "tenant_id", "entity_id"),
        Index("ix_entity_evidence_evidence", "projection_version", "tenant_id", "evidence_id"),
    )


class EntityIdentityClaimRecord(Base):
    __tablename__ = "entity_identity_claims"

    projection_version: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    entity_id: Mapped[str] = mapped_column(String(256), primary_key=True)
    entity_type: Mapped[str] = mapped_column(String(64), nullable=False)
    identity_key_name: Mapped[str] = mapped_column(String(128), primary_key=True)
    value_sha256: Mapped[str] = mapped_column(String(64), primary_key=True)
    value_json: Mapped[dict[str, Any]] = mapped_column(json_type, nullable=False)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    first_ingest_sequence: Mapped[int] = mapped_column(BigInteger, nullable=False)
    last_ingest_sequence: Mapped[int] = mapped_column(BigInteger, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    __table_args__ = (
        ForeignKeyConstraint(
            ["projection_version", "tenant_id", "entity_id"],
            ["entities.projection_version", "entities.tenant_id", "entities.entity_id"],
        ),
        CheckConstraint("length(value_sha256) = 64", name="ck_entity_identity_claims_hash_length"),
        CheckConstraint("first_seen <= last_seen", name="ck_entity_identity_claims_seen_order"),
        CheckConstraint(
            "first_ingest_sequence >= 1", name="ck_entity_identity_claims_first_sequence_positive"
        ),
        CheckConstraint(
            "last_ingest_sequence >= first_ingest_sequence",
            name="ck_entity_identity_claims_sequence_order",
        ),
        Index(
            "ix_entity_identity_claims_lookup",
            "projection_version",
            "tenant_id",
            "entity_type",
            "identity_key_name",
            "value_sha256",
        ),
    )


class RelationshipRecord(Base):
    __tablename__ = "relationships"

    projection_version: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    relationship_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    relationship_type: Mapped[str] = mapped_column(String(64), nullable=False)
    provenance: Mapped[str] = mapped_column(String(64), nullable=False)
    rule_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    rule_version: Mapped[str | None] = mapped_column(String(64), nullable=True)
    source_entity_id: Mapped[str] = mapped_column(String(256), nullable=False)
    source_entity_type: Mapped[str] = mapped_column(String(64), nullable=False)
    target_entity_id: Mapped[str] = mapped_column(String(256), nullable=False)
    target_entity_type: Mapped[str] = mapped_column(String(64), nullable=False)
    confidence: Mapped[float] = mapped_column(Float, nullable=False)
    ontology_name: Mapped[str] = mapped_column(String(128), nullable=False)
    ontology_version: Mapped[str] = mapped_column(String(64), nullable=False)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    first_ingest_sequence: Mapped[int] = mapped_column(BigInteger, nullable=False)
    last_ingest_sequence: Mapped[int] = mapped_column(BigInteger, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    __table_args__ = (
        CheckConstraint("length(relationship_id) = 32", name="ck_relationships_id_length"),
        CheckConstraint(
            "relationship_id = lower(relationship_id) "
            "AND relationship_id NOT LIKE '%g%' AND relationship_id NOT LIKE '%h%' "
            "AND relationship_id NOT LIKE '%i%' AND relationship_id NOT LIKE '%j%' "
            "AND relationship_id NOT LIKE '%k%' AND relationship_id NOT LIKE '%l%' "
            "AND relationship_id NOT LIKE '%m%' AND relationship_id NOT LIKE '%n%' "
            "AND relationship_id NOT LIKE '%o%' AND relationship_id NOT LIKE '%p%' "
            "AND relationship_id NOT LIKE '%q%' AND relationship_id NOT LIKE '%r%' "
            "AND relationship_id NOT LIKE '%s%' AND relationship_id NOT LIKE '%t%' "
            "AND relationship_id NOT LIKE '%u%' AND relationship_id NOT LIKE '%v%' "
            "AND relationship_id NOT LIKE '%w%' AND relationship_id NOT LIKE '%x%' "
            "AND relationship_id NOT LIKE '%y%' AND relationship_id NOT LIKE '%z%'",
            name="ck_relationships_id_lower_hex",
        ),
        CheckConstraint(
            "provenance IN ('observed', 'deterministic')",
            name="ck_relationships_provenance_supported",
        ),
        CheckConstraint(
            "provenance <> 'observed' OR (rule_id IS NULL AND rule_version IS NULL)",
            name="ck_relationships_observed_rule_identity",
        ),
        CheckConstraint(
            "provenance <> 'deterministic' OR ("
            "rule_id IS NOT NULL AND rule_version IS NOT NULL AND "
            "length(trim(rule_id)) > 0 AND length(trim(rule_version)) > 0)",
            name="ck_relationships_deterministic_rule_identity",
        ),
        CheckConstraint("confidence >= 0 AND confidence <= 1", name="ck_relationships_confidence"),
        CheckConstraint(
            "first_ingest_sequence >= 1", name="ck_relationships_first_sequence_positive"
        ),
        CheckConstraint(
            "last_ingest_sequence >= first_ingest_sequence",
            name="ck_relationships_sequence_order",
        ),
        CheckConstraint("first_seen <= last_seen", name="ck_relationships_seen_order"),
        CheckConstraint("length(source_entity_id) > 0", name="ck_relationships_source_id"),
        CheckConstraint("length(source_entity_type) > 0", name="ck_relationships_source_type"),
        CheckConstraint("length(target_entity_id) > 0", name="ck_relationships_target_id"),
        CheckConstraint("length(target_entity_type) > 0", name="ck_relationships_target_type"),
        Index(
            "ix_relationships_observed_direct_edge_unique",
            "projection_version",
            "tenant_id",
            "source_entity_id",
            "relationship_type",
            "target_entity_id",
            unique=True,
            sqlite_where=provenance == "observed",
            postgresql_where=provenance == "observed",
        ),
        Index(
            "ix_relationships_deterministic_rule_edge_unique",
            "projection_version",
            "tenant_id",
            "source_entity_id",
            "relationship_type",
            "target_entity_id",
            "rule_id",
            unique=True,
            sqlite_where=provenance == "deterministic",
            postgresql_where=provenance == "deterministic",
        ),
        Index(
            "ix_relationships_projection_tenant_source",
            "projection_version",
            "tenant_id",
            "source_entity_id",
            "relationship_type",
            "relationship_id",
        ),
        Index(
            "ix_relationships_projection_tenant_target",
            "projection_version",
            "tenant_id",
            "target_entity_id",
            "relationship_type",
            "relationship_id",
        ),
        Index(
            "ix_relationships_projection_tenant_type",
            "projection_version",
            "tenant_id",
            "relationship_type",
            "relationship_id",
        ),
        Index(
            "ix_relationships_projection_tenant_last_seen",
            "projection_version",
            "tenant_id",
            "last_seen",
            "relationship_id",
        ),
    )


class RelationshipObservationRecord(Base):
    __tablename__ = "relationship_observations"

    projection_version: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    relationship_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    observation_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    ingest_sequence: Mapped[int] = mapped_column(
        BigInteger, ForeignKey("observation_ingest_entries.ingest_sequence"), nullable=False
    )
    event_time: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    __table_args__ = (
        ForeignKeyConstraint(
            ["projection_version", "tenant_id", "relationship_id"],
            [
                "relationships.projection_version",
                "relationships.tenant_id",
                "relationships.relationship_id",
            ],
        ),
        ForeignKeyConstraint(
            ["tenant_id", "observation_id"],
            ["observations.tenant_id", "observations.observation_id"],
        ),
        Index(
            "ix_relationship_observations_relationship_sequence",
            "projection_version",
            "tenant_id",
            "relationship_id",
            "ingest_sequence",
        ),
        Index(
            "ix_relationship_observations_observation",
            "projection_version",
            "tenant_id",
            "observation_id",
        ),
    )


class RelationshipEvidenceRecord(Base):
    __tablename__ = "relationship_evidence"

    projection_version: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    relationship_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    evidence_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    first_ingest_sequence: Mapped[int] = mapped_column(BigInteger, nullable=False)
    last_ingest_sequence: Mapped[int] = mapped_column(BigInteger, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    __table_args__ = (
        ForeignKeyConstraint(
            ["projection_version", "tenant_id", "relationship_id"],
            [
                "relationships.projection_version",
                "relationships.tenant_id",
                "relationships.relationship_id",
            ],
        ),
        ForeignKeyConstraint(
            ["tenant_id", "evidence_id"], ["evidence_refs.tenant_id", "evidence_refs.evidence_id"]
        ),
        CheckConstraint("first_seen <= last_seen", name="ck_relationship_evidence_seen_order"),
        CheckConstraint(
            "first_ingest_sequence >= 1", name="ck_relationship_evidence_first_sequence_positive"
        ),
        CheckConstraint(
            "last_ingest_sequence >= first_ingest_sequence",
            name="ck_relationship_evidence_sequence_order",
        ),
        Index(
            "ix_relationship_evidence_relationship",
            "projection_version",
            "tenant_id",
            "relationship_id",
        ),
        Index(
            "ix_relationship_evidence_evidence", "projection_version", "tenant_id", "evidence_id"
        ),
    )


class RelationshipDerivationRecord(Base):
    __tablename__ = "relationship_derivations"

    relationship_projection_version: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    relationship_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    trigger_observation_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    correlation_projector_name: Mapped[str] = mapped_column(String(128), nullable=False)
    correlation_projection_version: Mapped[str] = mapped_column(String(64), nullable=False)
    rule_id: Mapped[str] = mapped_column(String(128), nullable=False)
    rule_version: Mapped[str] = mapped_column(String(64), nullable=False)
    trigger_ingest_sequence: Mapped[int] = mapped_column(BigInteger, nullable=False)
    event_time: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    confidence: Mapped[float] = mapped_column(Float, nullable=False)
    reason_code: Mapped[str] = mapped_column(String(128), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    __table_args__ = (
        ForeignKeyConstraint(
            ["relationship_projection_version", "tenant_id", "relationship_id"],
            [
                "relationships.projection_version",
                "relationships.tenant_id",
                "relationships.relationship_id",
            ],
        ),
        ForeignKeyConstraint(
            ["tenant_id", "trigger_observation_id"],
            ["observations.tenant_id", "observations.observation_id"],
        ),
        ForeignKeyConstraint(
            ["trigger_ingest_sequence"], ["observation_ingest_entries.ingest_sequence"]
        ),
        ForeignKeyConstraint(
            ["correlation_projector_name", "correlation_projection_version"],
            [
                "correlation_projection_configs.projector_name",
                "correlation_projection_configs.projection_version",
            ],
        ),
        CheckConstraint(
            "correlation_projector_name = 'correlation-projection'",
            name="ck_relationship_derivations_projector_name",
        ),
        CheckConstraint(
            "trigger_ingest_sequence >= 1", name="ck_relationship_derivations_trigger_sequence"
        ),
        CheckConstraint(
            "confidence >= 0 AND confidence <= 1", name="ck_relationship_derivations_confidence"
        ),
        CheckConstraint("length(trim(rule_id)) > 0", name="ck_relationship_derivations_rule_id"),
        CheckConstraint(
            "length(trim(rule_version)) > 0", name="ck_relationship_derivations_rule_version"
        ),
        CheckConstraint(
            "length(trim(reason_code)) > 0", name="ck_relationship_derivations_reason_code"
        ),
        Index(
            "ix_relationship_derivations_correlation_sequence",
            "correlation_projector_name",
            "correlation_projection_version",
            "trigger_ingest_sequence",
        ),
        Index(
            "ix_relationship_derivations_relationship_sequence",
            "relationship_projection_version",
            "tenant_id",
            "relationship_id",
            "trigger_ingest_sequence",
        ),
        Index(
            "ix_relationship_derivations_rule_sequence",
            "relationship_projection_version",
            "tenant_id",
            "rule_id",
            "trigger_ingest_sequence",
        ),
        Index(
            "ix_relationship_derivations_trigger_observation", "tenant_id", "trigger_observation_id"
        ),
    )


class RelationshipDerivationSupportRecord(Base):
    __tablename__ = "relationship_derivation_supports"

    relationship_projection_version: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    relationship_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    trigger_observation_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    support_relationship_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    __table_args__ = (
        ForeignKeyConstraint(
            [
                "relationship_projection_version",
                "tenant_id",
                "relationship_id",
                "trigger_observation_id",
            ],
            [
                "relationship_derivations.relationship_projection_version",
                "relationship_derivations.tenant_id",
                "relationship_derivations.relationship_id",
                "relationship_derivations.trigger_observation_id",
            ],
        ),
        ForeignKeyConstraint(
            ["relationship_projection_version", "tenant_id", "support_relationship_id"],
            [
                "relationships.projection_version",
                "relationships.tenant_id",
                "relationships.relationship_id",
            ],
        ),
        CheckConstraint(
            "support_relationship_id <> relationship_id",
            name="ck_relationship_derivation_supports_not_self",
        ),
    )


class RelationshipDerivationEvidenceRecord(Base):
    __tablename__ = "relationship_derivation_evidence"

    relationship_projection_version: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    relationship_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    trigger_observation_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    evidence_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    evidence_role: Mapped[str] = mapped_column(String(16), primary_key=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    __table_args__ = (
        ForeignKeyConstraint(
            [
                "relationship_projection_version",
                "tenant_id",
                "relationship_id",
                "trigger_observation_id",
            ],
            [
                "relationship_derivations.relationship_projection_version",
                "relationship_derivations.tenant_id",
                "relationship_derivations.relationship_id",
                "relationship_derivations.trigger_observation_id",
            ],
        ),
        ForeignKeyConstraint(
            ["tenant_id", "evidence_id"], ["evidence_refs.tenant_id", "evidence_refs.evidence_id"]
        ),
        CheckConstraint(
            "evidence_role IN ('trigger', 'support')",
            name="ck_relationship_derivation_evidence_role",
        ),
    )


class AttackSceneRecord(Base):
    __tablename__ = "attack_scenes"
    projection_version: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    scene_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    entity_projection_version: Mapped[str] = mapped_column(String(64), nullable=False)
    relationship_projection_version: Mapped[str] = mapped_column(String(64), nullable=False)
    title: Mapped[str] = mapped_column(String(256), nullable=False)
    state: Mapped[str] = mapped_column(String(32), nullable=False)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    first_ingest_sequence: Mapped[int] = mapped_column(BigInteger, nullable=False)
    last_ingest_sequence: Mapped[int] = mapped_column(BigInteger, nullable=False)
    summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    uncertainty_json: Mapped[list[str]] = mapped_column(json_type, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    withdrawn_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    withdrawn_reason: Mapped[str | None] = mapped_column(String(64), nullable=True)
    __table_args__ = (
        CheckConstraint(
            "(withdrawn_at IS NULL AND withdrawn_reason IS NULL) "
            "OR (withdrawn_at IS NOT NULL AND length(trim(withdrawn_reason)) > 0)",
            name="ck_attack_scenes_withdrawal",
        ),
        *(
            CheckConstraint(f"length(trim({c})) > 0", name=f"ck_attack_scenes_{c}_nonblank")
            for c in (
                "projection_version",
                "tenant_id",
                "scene_id",
                "entity_projection_version",
                "relationship_projection_version",
                "title",
            )
        ),
        CheckConstraint(f"state IN ({_INCIDENT_STATES})", name="ck_attack_scenes_state"),
        CheckConstraint("first_ingest_sequence >= 1", name="ck_attack_scenes_first_sequence"),
        CheckConstraint(
            "last_ingest_sequence >= first_ingest_sequence", name="ck_attack_scenes_sequence_order"
        ),
        CheckConstraint("first_seen <= last_seen", name="ck_attack_scenes_seen_order"),
        CheckConstraint(
            "CAST(uncertainty_json AS TEXT) LIKE '[%]'", name="ck_attack_scenes_uncertainty_array"
        ),
        Index("ix_attack_scenes_state", "projection_version", "tenant_id", "state", "scene_id"),
        Index("ix_attack_scenes_last_seen", "projection_version", "tenant_id", "last_seen"),
        Index(
            "ix_attack_scenes_last_sequence",
            "projection_version",
            "tenant_id",
            "last_ingest_sequence",
        ),
        Index(
            "ix_attack_scenes_relationship_graph", "relationship_projection_version", "tenant_id"
        ),
    )


class _AttackSceneMembership:
    projection_version: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    scene_id: Mapped[str] = mapped_column(String(128), primary_key=True)


class AttackSceneEntityRecord(_AttackSceneMembership, Base):
    __tablename__ = "attack_scene_entities"
    entity_projection_version: Mapped[str] = mapped_column(String(64), nullable=False)
    entity_id: Mapped[str] = mapped_column(String(256), primary_key=True)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    first_ingest_sequence: Mapped[int] = mapped_column(BigInteger, nullable=False)
    last_ingest_sequence: Mapped[int] = mapped_column(BigInteger, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    __table_args__ = (
        ForeignKeyConstraint(
            ["projection_version", "tenant_id", "scene_id"],
            [
                "attack_scenes.projection_version",
                "attack_scenes.tenant_id",
                "attack_scenes.scene_id",
            ],
        ),
        ForeignKeyConstraint(
            ["entity_projection_version", "tenant_id", "entity_id"],
            ["entities.projection_version", "entities.tenant_id", "entities.entity_id"],
        ),
        CheckConstraint(
            "first_ingest_sequence >= 1", name="ck_attack_scene_entities_first_sequence"
        ),
        CheckConstraint(
            "last_ingest_sequence >= first_ingest_sequence",
            name="ck_attack_scene_entities_sequence_order",
        ),
        CheckConstraint("first_seen <= last_seen", name="ck_attack_scene_entities_seen_order"),
        Index("ix_attack_scene_entities_scene", "projection_version", "tenant_id", "scene_id"),
        Index(
            "ix_attack_scene_entities_canonical",
            "entity_projection_version",
            "tenant_id",
            "entity_id",
        ),
        Index("ix_attack_scene_entities_lookup", "projection_version", "tenant_id", "entity_id"),
    )


class AttackSceneRelationshipRecord(_AttackSceneMembership, Base):
    __tablename__ = "attack_scene_relationships"
    relationship_projection_version: Mapped[str] = mapped_column(String(64), nullable=False)
    relationship_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    first_ingest_sequence: Mapped[int] = mapped_column(BigInteger, nullable=False)
    last_ingest_sequence: Mapped[int] = mapped_column(BigInteger, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    __table_args__ = (
        ForeignKeyConstraint(
            ["projection_version", "tenant_id", "scene_id"],
            [
                "attack_scenes.projection_version",
                "attack_scenes.tenant_id",
                "attack_scenes.scene_id",
            ],
        ),
        ForeignKeyConstraint(
            ["relationship_projection_version", "tenant_id", "relationship_id"],
            [
                "relationships.projection_version",
                "relationships.tenant_id",
                "relationships.relationship_id",
            ],
        ),
        CheckConstraint(
            "first_ingest_sequence >= 1", name="ck_attack_scene_relationships_first_sequence"
        ),
        CheckConstraint(
            "last_ingest_sequence >= first_ingest_sequence",
            name="ck_attack_scene_relationships_sequence_order",
        ),
        CheckConstraint("first_seen <= last_seen", name="ck_attack_scene_relationships_seen_order"),
        Index("ix_attack_scene_relationships_scene", "projection_version", "tenant_id", "scene_id"),
        Index(
            "ix_attack_scene_relationships_canonical",
            "relationship_projection_version",
            "tenant_id",
            "relationship_id",
        ),
        Index(
            "ix_attack_scene_relationships_lookup",
            "projection_version",
            "tenant_id",
            "relationship_id",
        ),
    )


class AttackSceneObservationRecord(_AttackSceneMembership, Base):
    __tablename__ = "attack_scene_observations"
    observation_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    ingest_sequence: Mapped[int] = mapped_column(
        BigInteger, ForeignKey("observation_ingest_entries.ingest_sequence"), nullable=False
    )
    event_time: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    __table_args__ = (
        ForeignKeyConstraint(
            ["projection_version", "tenant_id", "scene_id"],
            [
                "attack_scenes.projection_version",
                "attack_scenes.tenant_id",
                "attack_scenes.scene_id",
            ],
        ),
        ForeignKeyConstraint(
            ["tenant_id", "observation_id"],
            ["observations.tenant_id", "observations.observation_id"],
        ),
        Index(
            "ix_attack_scene_observations_order",
            "projection_version",
            "tenant_id",
            "scene_id",
            "ingest_sequence",
        ),
        Index(
            "ix_attack_scene_observations_lookup",
            "projection_version",
            "tenant_id",
            "observation_id",
        ),
        Index("ix_attack_scene_observations_sequence", "ingest_sequence"),
    )


class AttackSceneStateTransitionRecord(_AttackSceneMembership, Base):
    __tablename__ = "attack_scene_state_transitions"
    ingest_sequence: Mapped[int] = mapped_column(
        BigInteger,
        ForeignKey("observation_ingest_entries.ingest_sequence"),
        primary_key=True,
        autoincrement=False,
    )
    trigger_observation_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    from_state: Mapped[str] = mapped_column(String(32), nullable=False)
    to_state: Mapped[str] = mapped_column(String(32), nullable=False)
    reason_code: Mapped[str] = mapped_column(String(128), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    __table_args__ = (
        ForeignKeyConstraint(
            ["projection_version", "tenant_id", "scene_id"],
            [
                "attack_scenes.projection_version",
                "attack_scenes.tenant_id",
                "attack_scenes.scene_id",
            ],
        ),
        ForeignKeyConstraint(
            ["tenant_id", "trigger_observation_id"],
            ["observations.tenant_id", "observations.observation_id"],
        ),
        CheckConstraint("ingest_sequence >= 1", name="ck_attack_scene_transitions_sequence"),
        CheckConstraint(
            f"from_state IN ({_INCIDENT_STATES})", name="ck_attack_scene_transitions_from_state"
        ),
        CheckConstraint(
            f"to_state IN ({_INCIDENT_STATES})", name="ck_attack_scene_transitions_to_state"
        ),
        CheckConstraint("from_state <> to_state", name="ck_attack_scene_transitions_state_change"),
        CheckConstraint("length(trim(reason_code)) > 0", name="ck_attack_scene_transitions_reason"),
        Index(
            "ix_attack_scene_transitions_order",
            "projection_version",
            "tenant_id",
            "scene_id",
            "ingest_sequence",
        ),
        Index(
            "ix_attack_scene_transitions_state",
            "projection_version",
            "tenant_id",
            "to_state",
            "ingest_sequence",
        ),
        Index("ix_attack_scene_transitions_trigger", "tenant_id", "trigger_observation_id"),
    )
