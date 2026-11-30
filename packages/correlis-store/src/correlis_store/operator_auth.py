from __future__ import annotations

import uuid
from collections.abc import Callable
from datetime import UTC, datetime

from sqlalchemy.orm import Session

from .credential_security import (
    TokenParseError,
    parse_operator_token,
    parse_session_token,
    validate_credential_pepper,
    verify_operator_credential_digest,
    verify_session_digest,
)
from .models import (
    OperatorAuthEventRecord,
    OperatorCredentialRecord,
    OperatorRecord,
    OperatorSessionRecord,
    OperatorTenantGrantRecord,
)
from .operators import (
    AuthenticatedOperatorPrincipal,
    OperatorAuthenticationDecision,
    OperatorAuthEventKind,
    OperatorAuthOutcome,
    OperatorAuthReasonCode,
    OperatorRole,
    OperatorStatus,
    OperatorTenantAuthorizationDecision,
    OperatorTenantContext,
)


def _utcnow() -> datetime:
    return datetime.now(UTC)


def _aware(value: datetime) -> datetime:
    return value if value.tzinfo is not None else value.replace(tzinfo=UTC)


class OperatorAuthenticator:
    """Authenticates operator bearer tokens and authorizes tenant-scoped access.

    Every decision, successful or rejected, is appended to ``operator_auth_events``.
    Audit rows never contain tokens, secrets, digests, or request bodies.
    """

    def __init__(self, session: Session, pepper: str, *, now: Callable[[], datetime] | None = None):
        validate_credential_pepper(pepper)
        self.session = session
        self.pepper = pepper
        self.now = now or _utcnow

    def _record(
        self,
        *,
        occurred_at: datetime,
        kind: OperatorAuthEventKind,
        outcome: OperatorAuthOutcome,
        reason: OperatorAuthReasonCode,
        operator_id: str | None,
        credential_id: str | None,
        tenant_id: str | None,
        required_role: OperatorRole | None,
        request_id: str | None,
        request_method: str,
        request_path: str,
    ) -> None:
        self.session.add(
            OperatorAuthEventRecord(
                event_id=str(uuid.uuid4()),
                occurred_at=occurred_at,
                event_kind=kind.value,
                outcome=outcome.value,
                reason_code=reason.value,
                operator_id=operator_id,
                credential_id=credential_id,
                tenant_id=tenant_id[:128] if tenant_id else None,
                required_role=required_role.value if required_role else None,
                request_id=request_id,
                request_method=request_method[:16],
                request_path=request_path[:2048],
            )
        )

    def authenticate(
        self,
        presented_token: str | None,
        *,
        request_id: str | None,
        request_method: str,
        request_path: str,
    ) -> OperatorAuthenticationDecision:
        ts = self.now()
        operator_id: str | None = None
        credential_id: str | None = None

        def reject(reason: OperatorAuthReasonCode) -> OperatorAuthenticationDecision:
            self.session.rollback()
            self._record(
                occurred_at=ts,
                kind=OperatorAuthEventKind.AUTHENTICATION,
                outcome=OperatorAuthOutcome.REJECTED,
                reason=reason,
                operator_id=operator_id,
                credential_id=credential_id,
                tenant_id=None,
                required_role=None,
                request_id=request_id,
                request_method=request_method,
                request_path=request_path,
            )
            self.session.commit()
            return OperatorAuthenticationDecision(False, None, reason)

        if not presented_token:
            return reject(OperatorAuthReasonCode.CREDENTIALS_MISSING)
        try:
            parsed = parse_operator_token(presented_token)
        except TokenParseError:
            return reject(OperatorAuthReasonCode.TOKEN_MALFORMED)
        credential_id = parsed.credential_id
        cred = self.session.get(OperatorCredentialRecord, credential_id)
        if cred is None:
            return reject(OperatorAuthReasonCode.CREDENTIAL_NOT_FOUND)
        operator_id = cred.operator_id
        operator = self.session.get(OperatorRecord, operator_id)
        if operator is None:
            return reject(OperatorAuthReasonCode.OPERATOR_NOT_FOUND)
        if cred.token_version != parsed.token_version:
            return reject(OperatorAuthReasonCode.TOKEN_MALFORMED)
        if not verify_operator_credential_digest(
            pepper=self.pepper,
            credential_id=credential_id,
            secret=parsed.secret,
            expected_digest=cred.secret_digest,
            token_version=cred.token_version,
        ):
            return reject(OperatorAuthReasonCode.CREDENTIAL_SECRET_MISMATCH)
        if cred.revoked_at is not None:
            return reject(OperatorAuthReasonCode.CREDENTIAL_REVOKED)
        if _aware(cred.expires_at) <= ts:
            return reject(OperatorAuthReasonCode.CREDENTIAL_EXPIRED)
        if operator.status != OperatorStatus.ENABLED.value:
            return reject(OperatorAuthReasonCode.OPERATOR_DISABLED)
        cred.last_used_at = ts
        operator.last_authenticated_at = ts
        self._record(
            occurred_at=ts,
            kind=OperatorAuthEventKind.AUTHENTICATION,
            outcome=OperatorAuthOutcome.SUCCESS,
            reason=OperatorAuthReasonCode.AUTHENTICATED,
            operator_id=operator_id,
            credential_id=credential_id,
            tenant_id=None,
            required_role=None,
            request_id=request_id,
            request_method=request_method,
            request_path=request_path,
        )
        self.session.commit()
        return OperatorAuthenticationDecision(
            True,
            AuthenticatedOperatorPrincipal(operator_id, operator.display_name, credential_id),
            OperatorAuthReasonCode.AUTHENTICATED,
        )

    def authenticate_session(
        self,
        presented_token: str | None,
        *,
        request_id: str | None,
        request_method: str,
        request_path: str,
    ) -> OperatorAuthenticationDecision:
        """Authenticate a browser session token; the principal's credential ID is the session ID."""

        ts = self.now()
        operator_id: str | None = None
        session_id: str | None = None

        def finish(
            reason: OperatorAuthReasonCode,
            principal: AuthenticatedOperatorPrincipal | None = None,
        ) -> OperatorAuthenticationDecision:
            if principal is None:
                self.session.rollback()
            self._record(
                occurred_at=ts,
                kind=OperatorAuthEventKind.AUTHENTICATION,
                outcome=OperatorAuthOutcome.SUCCESS if principal else OperatorAuthOutcome.REJECTED,
                reason=reason,
                operator_id=operator_id,
                credential_id=session_id,
                tenant_id=None,
                required_role=None,
                request_id=request_id,
                request_method=request_method,
                request_path=request_path,
            )
            self.session.commit()
            return OperatorAuthenticationDecision(principal is not None, principal, reason)

        if not presented_token:
            return finish(OperatorAuthReasonCode.CREDENTIALS_MISSING)
        try:
            parsed = parse_session_token(presented_token)
        except TokenParseError:
            return finish(OperatorAuthReasonCode.SESSION_MALFORMED)
        session_id = parsed.credential_id
        record = self.session.get(OperatorSessionRecord, session_id)
        if record is None:
            return finish(OperatorAuthReasonCode.SESSION_NOT_FOUND)
        operator_id = record.operator_id
        if record.token_version != parsed.token_version or not verify_session_digest(
            pepper=self.pepper,
            session_id=session_id,
            secret=parsed.secret,
            expected_digest=record.secret_digest,
            token_version=record.token_version,
        ):
            return finish(OperatorAuthReasonCode.SESSION_SECRET_MISMATCH)
        if record.revoked_at is not None:
            return finish(OperatorAuthReasonCode.SESSION_REVOKED)
        if _aware(record.expires_at) <= ts:
            return finish(OperatorAuthReasonCode.SESSION_EXPIRED)
        operator = self.session.get(OperatorRecord, operator_id)
        if operator is None:
            return finish(OperatorAuthReasonCode.OPERATOR_NOT_FOUND)
        if operator.status != OperatorStatus.ENABLED.value:
            return finish(OperatorAuthReasonCode.OPERATOR_DISABLED)
        record.last_seen_at = ts
        operator.last_authenticated_at = ts
        return finish(
            OperatorAuthReasonCode.SESSION_AUTHENTICATED,
            AuthenticatedOperatorPrincipal(operator_id, operator.display_name, session_id),
        )

    def record_login(
        self,
        reason: OperatorAuthReasonCode,
        *,
        operator_id: str | None,
        session_id: str | None,
        request_id: str | None,
        request_method: str,
        request_path: str,
    ) -> None:
        """Audit an OIDC login outcome; never stores tokens or identity claims."""

        succeeded = reason == OperatorAuthReasonCode.OIDC_LOGIN_SUCCEEDED
        self._record(
            occurred_at=self.now(),
            kind=OperatorAuthEventKind.AUTHENTICATION,
            outcome=OperatorAuthOutcome.SUCCESS if succeeded else OperatorAuthOutcome.REJECTED,
            reason=reason,
            operator_id=operator_id,
            credential_id=session_id,
            tenant_id=None,
            required_role=None,
            request_id=request_id,
            request_method=request_method,
            request_path=request_path,
        )
        self.session.commit()

    def authorize_tenant(
        self,
        principal: AuthenticatedOperatorPrincipal,
        tenant_id: str,
        minimum_role: OperatorRole,
        *,
        request_id: str | None,
        request_method: str,
        request_path: str,
    ) -> OperatorTenantAuthorizationDecision:
        """Resolve the principal's grant for ``tenant_id`` and require ``minimum_role``.

        Callers should present a missing grant and an insufficient role identically
        to clients; the distinct reason codes exist only in the audit log.
        """

        ts = self.now()
        grant = self.session.get(
            OperatorTenantGrantRecord,
            {"operator_id": principal.operator_id, "tenant_id": tenant_id},
        )
        if grant is None:
            reason = OperatorAuthReasonCode.TENANT_GRANT_MISSING
            context = None
        elif not OperatorRole(grant.role).satisfies(minimum_role):
            reason = OperatorAuthReasonCode.TENANT_ROLE_INSUFFICIENT
            context = None
        else:
            reason = OperatorAuthReasonCode.TENANT_AUTHORIZED
            context = OperatorTenantContext(
                principal.operator_id, principal.credential_id, tenant_id, OperatorRole(grant.role)
            )
        self._record(
            occurred_at=ts,
            kind=OperatorAuthEventKind.AUTHORIZATION,
            outcome=OperatorAuthOutcome.SUCCESS if context else OperatorAuthOutcome.REJECTED,
            reason=reason,
            operator_id=principal.operator_id,
            credential_id=principal.credential_id,
            tenant_id=tenant_id,
            required_role=minimum_role,
            request_id=request_id,
            request_method=request_method,
            request_path=request_path,
        )
        self.session.commit()
        return OperatorTenantAuthorizationDecision(context is not None, context, reason)


def is_operator_principal_active(
    session: Session, principal: AuthenticatedOperatorPrincipal, *, now: datetime | None = None
) -> bool:
    ts = now or _utcnow()
    cred = session.get(OperatorCredentialRecord, principal.credential_id)
    if cred is None or cred.operator_id != principal.operator_id:
        return False
    if cred.revoked_at is not None or _aware(cred.expires_at) <= ts:
        return False
    operator = session.get(OperatorRecord, principal.operator_id)
    return operator is not None and operator.status == OperatorStatus.ENABLED.value


def is_operator_tenant_access_active(
    session: Session,
    principal: AuthenticatedOperatorPrincipal,
    tenant_id: str,
    minimum_role: OperatorRole,
    *,
    browser_session: bool,
    now: datetime | None = None,
) -> bool:
    """Recheck, for a long-lived request, that the credential and tenant grant still hold.

    ``browser_session`` selects whether ``principal.credential_id`` names a browser
    session or an API credential.
    """

    ts = now or _utcnow()
    if browser_session:
        record = session.get(OperatorSessionRecord, principal.credential_id)
        if (
            record is None
            or record.operator_id != principal.operator_id
            or record.revoked_at is not None
            or _aware(record.expires_at) <= ts
        ):
            return False
        operator = session.get(OperatorRecord, principal.operator_id)
        if operator is None or operator.status != OperatorStatus.ENABLED.value:
            return False
    elif not is_operator_principal_active(session, principal, now=ts):
        return False
    grant = session.get(
        OperatorTenantGrantRecord, {"operator_id": principal.operator_id, "tenant_id": tenant_id}
    )
    return grant is not None and OperatorRole(grant.role).satisfies(minimum_role)
