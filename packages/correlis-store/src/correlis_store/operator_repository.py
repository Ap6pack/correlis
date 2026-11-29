from __future__ import annotations

import uuid
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from .credential_security import (
    TOKEN_VERSION,
    generate_operator_token,
    operator_credential_digest,
    validate_credential_pepper,
)
from .models import (
    OperatorAuthEventRecord,
    OperatorCredentialRecord,
    OperatorRecord,
    OperatorTenantGrantRecord,
)
from .operators import (
    DEFAULT_OPERATOR_CREDENTIAL_LIFETIME,
    MAX_OPERATOR_CREDENTIAL_LIFETIME,
    IssuedOperatorCredential,
    Operator,
    OperatorAuthEvent,
    OperatorAuthEventKind,
    OperatorAuthOutcome,
    OperatorAuthReasonCode,
    OperatorCredential,
    OperatorRole,
    OperatorStatus,
    OperatorTenantGrant,
)

MAX_LIST_LIMIT = 500
MAX_IDENTIFIER_LENGTH = 128


class OperatorAlreadyExists(Exception):
    pass


class OperatorNotFound(Exception):
    pass


class OperatorDisabled(Exception):
    pass


class OperatorCredentialNotFound(Exception):
    pass


class OperatorTenantGrantNotFound(Exception):
    pass


class InvalidOperatorCredentialExpiration(Exception):
    pass


def _now() -> datetime:
    return datetime.now(UTC)


def _aware(value: datetime) -> datetime:
    return value if value.tzinfo is not None else value.replace(tzinfo=UTC)


def _clean(value: str | None, name: str, *, max_length: int = MAX_IDENTIFIER_LENGTH) -> str:
    value = (value or "").strip()
    if not value:
        raise ValueError(f"{name} is required")
    if len(value) > max_length:
        raise ValueError(f"{name} must be at most {max_length} characters")
    return value


def _limit(limit: int) -> None:
    if limit < 1 or limit > MAX_LIST_LIMIT:
        raise ValueError(f"limit must be between 1 and {MAX_LIST_LIMIT}")


def _operator(r: OperatorRecord) -> Operator:
    return Operator(
        r.operator_id,
        r.display_name,
        OperatorStatus(r.status),
        r.created_at,
        r.updated_at,
        r.disabled_at,
        r.last_authenticated_at,
    )


def _grant(r: OperatorTenantGrantRecord) -> OperatorTenantGrant:
    return OperatorTenantGrant(
        r.operator_id, r.tenant_id, OperatorRole(r.role), r.granted_by, r.granted_at, r.updated_at
    )


def _credential(r: OperatorCredentialRecord) -> OperatorCredential:
    return OperatorCredential(
        r.credential_id,
        r.operator_id,
        r.name,
        r.token_version,
        r.created_at,
        r.expires_at,
        r.revoked_at,
        r.last_used_at,
    )


def _event(r: OperatorAuthEventRecord) -> OperatorAuthEvent:
    return OperatorAuthEvent(
        r.event_id,
        r.occurred_at,
        OperatorAuthEventKind(r.event_kind),
        OperatorAuthOutcome(r.outcome),
        OperatorAuthReasonCode(r.reason_code),
        r.operator_id,
        r.credential_id,
        r.tenant_id,
        OperatorRole(r.required_role) if r.required_role else None,
        r.request_id,
        r.request_method,
        r.request_path,
    )


class OperatorRepository:
    """Offline administration of operators, tenant grants, and operator credentials."""

    def __init__(
        self,
        session_or_factory: Session | sessionmaker[Session] | Callable[[], Session],
        *,
        now: Callable[[], datetime] | None = None,
    ):
        self._session_or_factory = session_or_factory
        self._now = now or _now

    @contextmanager
    def _session_scope(self) -> Iterator[Session]:
        if isinstance(self._session_or_factory, Session):
            yield self._session_or_factory
            return
        s = self._session_or_factory()
        try:
            yield s
        finally:
            s.close()

    @staticmethod
    def _require_operator(s: Session, operator_id: str) -> OperatorRecord:
        r = s.get(OperatorRecord, operator_id)
        if r is None:
            raise OperatorNotFound(f"operator not found: {operator_id}")
        return r

    def create_operator(self, *, display_name: str, operator_id: str | None = None) -> Operator:
        display_name = _clean(display_name, "display_name", max_length=256)
        operator_id = _clean(operator_id or str(uuid.uuid4()), "operator_id")
        ts = self._now()
        with self._session_scope() as s:
            rec = OperatorRecord(
                operator_id=operator_id,
                display_name=display_name,
                status=OperatorStatus.ENABLED.value,
                created_at=ts,
                updated_at=ts,
            )
            s.add(rec)
            try:
                s.commit()
            except IntegrityError as exc:
                s.rollback()
                raise OperatorAlreadyExists(f"operator already exists: {operator_id}") from exc
            return _operator(rec)

    def get_operator(self, operator_id: str) -> Operator | None:
        with self._session_scope() as s:
            r = s.get(OperatorRecord, operator_id)
            return _operator(r) if r else None

    def list_operators(self, *, limit: int = 100) -> list[Operator]:
        _limit(limit)
        with self._session_scope() as s:
            stmt = select(OperatorRecord).order_by(OperatorRecord.operator_id).limit(limit)
            return [_operator(r) for r in s.scalars(stmt)]

    def disable_operator(self, operator_id: str) -> Operator:
        with self._session_scope() as s:
            r = self._require_operator(s, operator_id)
            if r.status != OperatorStatus.DISABLED.value:
                ts = self._now()
                r.status = OperatorStatus.DISABLED.value
                r.disabled_at = ts
                r.updated_at = ts
            s.commit()
            return _operator(r)

    def enable_operator(self, operator_id: str) -> Operator:
        with self._session_scope() as s:
            r = self._require_operator(s, operator_id)
            if r.status != OperatorStatus.ENABLED.value:
                r.status = OperatorStatus.ENABLED.value
                r.disabled_at = None
                r.updated_at = self._now()
            s.commit()
            return _operator(r)

    def grant_tenant_role(
        self, operator_id: str, tenant_id: str, role: OperatorRole | str, *, granted_by: str
    ) -> OperatorTenantGrant:
        tenant_id = _clean(tenant_id, "tenant_id")
        granted_by = _clean(granted_by, "granted_by")
        role = OperatorRole(role)
        ts = self._now()
        with self._session_scope() as s:
            self._require_operator(s, operator_id)
            r = s.get(
                OperatorTenantGrantRecord, {"operator_id": operator_id, "tenant_id": tenant_id}
            )
            if r is None:
                r = OperatorTenantGrantRecord(
                    operator_id=operator_id,
                    tenant_id=tenant_id,
                    role=role.value,
                    granted_by=granted_by,
                    granted_at=ts,
                    updated_at=ts,
                )
                s.add(r)
            elif r.role != role.value:
                r.role = role.value
                r.granted_by = granted_by
                r.updated_at = ts
            s.commit()
            return _grant(r)

    def revoke_tenant_grant(self, operator_id: str, tenant_id: str) -> OperatorTenantGrant:
        with self._session_scope() as s:
            r = s.get(
                OperatorTenantGrantRecord, {"operator_id": operator_id, "tenant_id": tenant_id}
            )
            if r is None:
                raise OperatorTenantGrantNotFound(
                    f"tenant grant not found: operator {operator_id}, tenant {tenant_id}"
                )
            grant = _grant(r)
            s.delete(r)
            s.commit()
            return grant

    def list_tenant_grants(
        self, *, operator_id: str | None = None, tenant_id: str | None = None
    ) -> list[OperatorTenantGrant]:
        with self._session_scope() as s:
            stmt = select(OperatorTenantGrantRecord)
            if operator_id:
                stmt = stmt.where(OperatorTenantGrantRecord.operator_id == operator_id)
            if tenant_id:
                stmt = stmt.where(OperatorTenantGrantRecord.tenant_id == tenant_id)
            stmt = stmt.order_by(
                OperatorTenantGrantRecord.tenant_id, OperatorTenantGrantRecord.operator_id
            )
            return [_grant(r) for r in s.scalars(stmt)]

    def issue_credential(
        self,
        operator_id: str,
        *,
        name: str,
        pepper: str,
        expires_at: datetime | None = None,
    ) -> IssuedOperatorCredential:
        validate_credential_pepper(pepper)
        ts = self._now()
        expires_at = (
            ts + DEFAULT_OPERATOR_CREDENTIAL_LIFETIME if expires_at is None else _aware(expires_at)
        )
        if expires_at <= ts:
            raise InvalidOperatorCredentialExpiration("expires_at must be in the future")
        if expires_at - ts > MAX_OPERATOR_CREDENTIAL_LIFETIME:
            raise InvalidOperatorCredentialExpiration(
                f"expires_at must be within {MAX_OPERATOR_CREDENTIAL_LIFETIME.days} days"
            )
        name = _clean(name, "name", max_length=256)
        with self._session_scope() as s:
            op = self._require_operator(s, operator_id)
            if op.status != OperatorStatus.ENABLED.value:
                raise OperatorDisabled(f"operator is disabled: {operator_id}")
            cid, secret, token = generate_operator_token()
            rec = OperatorCredentialRecord(
                credential_id=cid,
                operator_id=operator_id,
                name=name,
                token_version=TOKEN_VERSION,
                secret_digest=operator_credential_digest(
                    pepper=pepper, credential_id=cid, secret=secret
                ),
                created_at=ts,
                expires_at=expires_at,
            )
            s.add(rec)
            s.commit()
            return IssuedOperatorCredential(_credential(rec), token)

    def list_credentials(self, operator_id: str) -> list[OperatorCredential]:
        with self._session_scope() as s:
            stmt = (
                select(OperatorCredentialRecord)
                .where(OperatorCredentialRecord.operator_id == operator_id)
                .order_by(
                    OperatorCredentialRecord.created_at, OperatorCredentialRecord.credential_id
                )
            )
            return [_credential(r) for r in s.scalars(stmt)]

    def revoke_credential(self, credential_id: str) -> OperatorCredential:
        with self._session_scope() as s:
            r = s.get(OperatorCredentialRecord, credential_id)
            if r is None:
                raise OperatorCredentialNotFound(f"operator credential not found: {credential_id}")
            if r.revoked_at is None:
                r.revoked_at = self._now()
            s.commit()
            return _credential(r)

    def list_auth_events(
        self,
        *,
        operator_id: str | None = None,
        tenant_id: str | None = None,
        limit: int = 100,
    ) -> list[OperatorAuthEvent]:
        _limit(limit)
        with self._session_scope() as s:
            stmt = select(OperatorAuthEventRecord)
            if operator_id:
                stmt = stmt.where(OperatorAuthEventRecord.operator_id == operator_id)
            if tenant_id:
                stmt = stmt.where(OperatorAuthEventRecord.tenant_id == tenant_id)
            stmt = stmt.order_by(
                OperatorAuthEventRecord.occurred_at.desc(), OperatorAuthEventRecord.event_id.desc()
            ).limit(limit)
            return [_event(r) for r in s.scalars(stmt)]
