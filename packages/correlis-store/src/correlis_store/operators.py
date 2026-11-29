from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import StrEnum

DEFAULT_OPERATOR_CREDENTIAL_LIFETIME = timedelta(days=30)
MAX_OPERATOR_CREDENTIAL_LIFETIME = timedelta(days=90)


class OperatorStatus(StrEnum):
    ENABLED = "enabled"
    DISABLED = "disabled"


class OperatorRole(StrEnum):
    VIEWER = "viewer"
    ANALYST = "analyst"
    ADMIN = "admin"

    @property
    def rank(self) -> int:
        return _ROLE_RANK[self]

    def satisfies(self, minimum: OperatorRole) -> bool:
        return self.rank >= minimum.rank


_ROLE_RANK = {OperatorRole.VIEWER: 1, OperatorRole.ANALYST: 2, OperatorRole.ADMIN: 3}


class OperatorAuthEventKind(StrEnum):
    AUTHENTICATION = "authentication"
    AUTHORIZATION = "authorization"


class OperatorAuthOutcome(StrEnum):
    SUCCESS = "success"
    REJECTED = "rejected"


class OperatorAuthReasonCode(StrEnum):
    AUTHENTICATED = "authenticated"
    CREDENTIALS_MISSING = "credentials_missing"
    TOKEN_MALFORMED = "token_malformed"
    CREDENTIAL_NOT_FOUND = "credential_not_found"
    CREDENTIAL_SECRET_MISMATCH = "credential_secret_mismatch"
    CREDENTIAL_REVOKED = "credential_revoked"
    CREDENTIAL_EXPIRED = "credential_expired"
    OPERATOR_NOT_FOUND = "operator_not_found"
    OPERATOR_DISABLED = "operator_disabled"
    TENANT_AUTHORIZED = "tenant_authorized"
    TENANT_GRANT_MISSING = "tenant_grant_missing"
    TENANT_ROLE_INSUFFICIENT = "tenant_role_insufficient"


@dataclass(frozen=True, slots=True)
class Operator:
    operator_id: str
    display_name: str
    status: OperatorStatus
    created_at: datetime
    updated_at: datetime
    disabled_at: datetime | None
    last_authenticated_at: datetime | None


@dataclass(frozen=True, slots=True)
class OperatorTenantGrant:
    operator_id: str
    tenant_id: str
    role: OperatorRole
    granted_by: str
    granted_at: datetime
    updated_at: datetime


@dataclass(frozen=True, slots=True)
class OperatorCredential:
    credential_id: str
    operator_id: str
    name: str
    token_version: str
    created_at: datetime
    expires_at: datetime
    revoked_at: datetime | None
    last_used_at: datetime | None


@dataclass(frozen=True, slots=True)
class IssuedOperatorCredential:
    credential: OperatorCredential
    token: str = field(repr=False)


@dataclass(frozen=True, slots=True)
class AuthenticatedOperatorPrincipal:
    operator_id: str
    display_name: str
    credential_id: str


@dataclass(frozen=True, slots=True)
class OperatorTenantContext:
    """Trusted tenant scope for one request, produced only by tenant authorization."""

    operator_id: str
    credential_id: str
    tenant_id: str
    role: OperatorRole


@dataclass(frozen=True, slots=True)
class OperatorAuthenticationDecision:
    authenticated: bool
    principal: AuthenticatedOperatorPrincipal | None
    reason_code: OperatorAuthReasonCode


@dataclass(frozen=True, slots=True)
class OperatorTenantAuthorizationDecision:
    authorized: bool
    context: OperatorTenantContext | None
    reason_code: OperatorAuthReasonCode


@dataclass(frozen=True, slots=True)
class OperatorAuthEvent:
    event_id: str
    occurred_at: datetime
    event_kind: OperatorAuthEventKind
    outcome: OperatorAuthOutcome
    reason_code: OperatorAuthReasonCode
    operator_id: str | None
    credential_id: str | None
    tenant_id: str | None
    required_role: OperatorRole | None
    request_id: str | None
    request_method: str
    request_path: str
