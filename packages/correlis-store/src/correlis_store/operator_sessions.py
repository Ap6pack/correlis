"""OIDC identity links and browser sessions for operators.

An OIDC identity (issuer plus subject) signs in only when an administrator has
linked it to an existing operator; unknown identities are refused. Sessions use
the same opaque-token design as API credentials: the browser holds
``correlis_sess_v1.<session_id>.<secret>`` and the database stores only an HMAC
digest. Sessions always expire and can be revoked individually or per operator.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta

from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from .credential_security import (
    TOKEN_VERSION,
    generate_session_token,
    session_csrf_token,
    session_digest,
    validate_credential_pepper,
)
from .models import OperatorOidcIdentityRecord, OperatorRecord, OperatorSessionRecord
from .operator_repository import OperatorDisabled, OperatorNotFound
from .operators import (
    DEFAULT_OPERATOR_SESSION_LIFETIME,
    MAX_OPERATOR_SESSION_LIFETIME,
    IssuedOperatorSession,
    OperatorOidcIdentity,
    OperatorSession,
    OperatorStatus,
)


class OidcIdentityAlreadyLinked(Exception):
    pass


class OidcIdentityNotLinked(Exception):
    pass


class OperatorSessionNotFound(Exception):
    pass


def _now() -> datetime:
    return datetime.now(UTC)


def _clean(value: str | None, name: str, max_length: int) -> str:
    value = (value or "").strip()
    if not value:
        raise ValueError(f"{name} is required")
    if len(value) > max_length:
        raise ValueError(f"{name} must be at most {max_length} characters")
    return value


def _identity(r: OperatorOidcIdentityRecord) -> OperatorOidcIdentity:
    return OperatorOidcIdentity(r.issuer, r.subject, r.operator_id, r.linked_by, r.linked_at)


def _session(r: OperatorSessionRecord) -> OperatorSession:
    return OperatorSession(
        r.session_id,
        r.operator_id,
        r.oidc_issuer,
        r.oidc_subject,
        r.created_at,
        r.expires_at,
        r.revoked_at,
        r.last_seen_at,
    )


class OperatorSessionRepository:
    def __init__(
        self,
        session_or_factory: Session | sessionmaker[Session] | Callable[[], Session],
        *,
        now: Callable[[], datetime] | None = None,
    ):
        self._session_or_factory = session_or_factory
        self._now = now or _now

    @contextmanager
    def _scope(self) -> Iterator[Session]:
        if isinstance(self._session_or_factory, Session):
            yield self._session_or_factory
            return
        s = self._session_or_factory()
        try:
            yield s
        finally:
            s.close()

    def link_oidc_identity(
        self, operator_id: str, *, issuer: str, subject: str, linked_by: str
    ) -> OperatorOidcIdentity:
        issuer = _clean(issuer, "issuer", 512)
        subject = _clean(subject, "subject", 256)
        linked_by = _clean(linked_by, "linked_by", 128)
        with self._scope() as s:
            if s.get(OperatorRecord, operator_id) is None:
                raise OperatorNotFound(f"operator not found: {operator_id}")
            existing = s.get(OperatorOidcIdentityRecord, {"issuer": issuer, "subject": subject})
            if existing is not None:
                raise OidcIdentityAlreadyLinked(
                    f"OIDC identity is already linked to operator {existing.operator_id}"
                )
            record = OperatorOidcIdentityRecord(
                issuer=issuer,
                subject=subject,
                operator_id=operator_id,
                linked_by=linked_by,
                linked_at=self._now(),
            )
            s.add(record)
            try:
                s.commit()
            except IntegrityError as exc:
                s.rollback()
                raise OidcIdentityAlreadyLinked("OIDC identity is already linked") from exc
            return _identity(record)

    def unlink_oidc_identity(self, *, issuer: str, subject: str) -> OperatorOidcIdentity:
        """Remove a link and revoke the sessions it created."""

        with self._scope() as s:
            record = s.get(OperatorOidcIdentityRecord, {"issuer": issuer, "subject": subject})
            if record is None:
                raise OidcIdentityNotLinked("OIDC identity is not linked")
            identity = _identity(record)
            s.delete(record)
            s.execute(
                update(OperatorSessionRecord)
                .where(
                    OperatorSessionRecord.oidc_issuer == issuer,
                    OperatorSessionRecord.oidc_subject == subject,
                    OperatorSessionRecord.revoked_at.is_(None),
                )
                .values(revoked_at=self._now())
            )
            s.commit()
            return identity

    def list_oidc_identities(self, operator_id: str) -> list[OperatorOidcIdentity]:
        with self._scope() as s:
            stmt = (
                select(OperatorOidcIdentityRecord)
                .where(OperatorOidcIdentityRecord.operator_id == operator_id)
                .order_by(OperatorOidcIdentityRecord.issuer, OperatorOidcIdentityRecord.subject)
            )
            return [_identity(r) for r in s.scalars(stmt)]

    def resolve_oidc_identity(self, *, issuer: str, subject: str) -> str | None:
        """Return the linked operator ID, or ``None`` for an unknown identity."""

        with self._scope() as s:
            record = s.get(OperatorOidcIdentityRecord, {"issuer": issuer, "subject": subject})
            return record.operator_id if record else None

    def create_session(
        self,
        operator_id: str,
        *,
        pepper: str,
        lifetime: timedelta = DEFAULT_OPERATOR_SESSION_LIFETIME,
        oidc_issuer: str | None = None,
        oidc_subject: str | None = None,
    ) -> IssuedOperatorSession:
        validate_credential_pepper(pepper)
        if lifetime <= timedelta(0) or lifetime > MAX_OPERATOR_SESSION_LIFETIME:
            raise ValueError(
                f"session lifetime must be within {MAX_OPERATOR_SESSION_LIFETIME.days} days"
            )
        now = self._now()
        with self._scope() as s:
            operator = s.get(OperatorRecord, operator_id)
            if operator is None:
                raise OperatorNotFound(f"operator not found: {operator_id}")
            if operator.status != OperatorStatus.ENABLED.value:
                raise OperatorDisabled(f"operator is disabled: {operator_id}")
            session_id, secret, token = generate_session_token()
            record = OperatorSessionRecord(
                session_id=session_id,
                operator_id=operator_id,
                token_version=TOKEN_VERSION,
                secret_digest=session_digest(pepper=pepper, session_id=session_id, secret=secret),
                oidc_issuer=oidc_issuer,
                oidc_subject=oidc_subject,
                created_at=now,
                expires_at=now + lifetime,
            )
            s.add(record)
            s.commit()
            return IssuedOperatorSession(
                _session(record),
                token,
                session_csrf_token(pepper=pepper, session_id=session_id),
            )

    def revoke_session(self, session_id: str) -> OperatorSession:
        with self._scope() as s:
            record = s.get(OperatorSessionRecord, session_id)
            if record is None:
                raise OperatorSessionNotFound(f"operator session not found: {session_id}")
            if record.revoked_at is None:
                record.revoked_at = self._now()
            s.commit()
            return _session(record)

    def revoke_operator_sessions(self, operator_id: str) -> int:
        with self._scope() as s:
            result = s.execute(
                update(OperatorSessionRecord)
                .where(
                    OperatorSessionRecord.operator_id == operator_id,
                    OperatorSessionRecord.revoked_at.is_(None),
                )
                .values(revoked_at=self._now())
            )
            s.commit()
            return int(result.rowcount or 0)

    def list_sessions(self, operator_id: str) -> list[OperatorSession]:
        with self._scope() as s:
            stmt = (
                select(OperatorSessionRecord)
                .where(OperatorSessionRecord.operator_id == operator_id)
                .order_by(OperatorSessionRecord.created_at, OperatorSessionRecord.session_id)
            )
            return [_session(r) for r in s.scalars(stmt)]
