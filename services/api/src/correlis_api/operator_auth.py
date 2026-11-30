"""Operator authentication and tenant authorization dependencies.

Every route under ``/api/v1/tenants/{tenant_id}/`` must depend on
:func:`require_tenant_role`. Route handlers receive the tenant only through the
returned :class:`OperatorTenantContext`, never from the raw path parameter.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Annotated

from correlis_store import (
    AuthenticatedOperatorPrincipal,
    CredentialPepperConfigurationError,
    OperatorAuthenticator,
    OperatorAuthReasonCode,
    OperatorRole,
    OperatorTenantContext,
)
from correlis_store.credential_security import verify_session_csrf_token
from fastapi import Depends, HTTPException, Path, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from .dependencies import get_database_session
from .rate_limit import enforce
from .request_context import get_request_id
from .session_cookies import CSRF_HEADER, SAFE_METHODS, session_cookie_name

bearer = HTTPBearer(auto_error=False)
TENANT_GUARD_ATTRIBUTE = "__correlis_tenant_guard__"
TENANT_ID_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$"

REQUIRED = {
    "code": "operator_credentials_required",
    "message": "Operator credentials are required.",
}
FAILED = {
    "code": "operator_authentication_failed",
    "message": "Operator credentials are invalid or inactive.",
}
NOT_CONFIGURED = {
    "code": "operator_authentication_not_configured",
    "message": "Operator authentication is not configured.",
}
NOT_FOUND = {"code": "not_found", "message": "The requested resource was not found."}
CSRF_INVALID = {
    "code": "csrf_token_invalid",
    "message": "Cookie-authenticated changes require a valid X-CSRF-Token header.",
}


def _bearer_error(detail: dict[str, str]) -> HTTPException:
    return HTTPException(status_code=401, detail=detail, headers={"WWW-Authenticate": "Bearer"})


def _authenticator(request: Request, session: Session) -> OperatorAuthenticator:
    try:
        return OperatorAuthenticator(session, request.app.state.settings.credential_pepper)
    except CredentialPepperConfigurationError as exc:
        raise HTTPException(status_code=503, detail=NOT_CONFIGURED) from exc


def get_authenticated_operator(
    request: Request,
    session: Annotated[Session, Depends(get_database_session)],
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
) -> AuthenticatedOperatorPrincipal:
    token = (
        credentials.credentials if credentials and credentials.scheme.lower() == "bearer" else None
    )
    settings = request.app.state.settings
    cookie = request.cookies.get(session_cookie_name(settings))
    authenticator = _authenticator(request, session)
    audit = {
        "request_id": get_request_id(request),
        "request_method": request.method,
        "request_path": request.url.path,
    }
    if token is None and cookie:
        # Browser session: ambient credentials, so unsafe methods need the CSRF token.
        decision = authenticator.authenticate_session(cookie, **audit)
        method = "session"
    else:
        decision = authenticator.authenticate(token, **audit)
        method = "bearer"
    if decision.authenticated and decision.principal is not None:
        csrf_required = method == "session" and request.method not in SAFE_METHODS
        if csrf_required and not verify_session_csrf_token(
            pepper=settings.credential_pepper,
            session_id=decision.principal.credential_id,
            presented=request.headers.get(CSRF_HEADER),
        ):
            raise HTTPException(status_code=403, detail=CSRF_INVALID)
        enforce(
            getattr(request.app.state, "operator_rate_limiter", None),
            ("operator", decision.principal.operator_id),
        )
        request.state.operator_auth_method = method
        return decision.principal
    if decision.reason_code == OperatorAuthReasonCode.CREDENTIALS_MISSING:
        raise _bearer_error(REQUIRED)
    raise _bearer_error(FAILED)


def require_tenant_role(minimum_role: OperatorRole) -> Callable[..., OperatorTenantContext]:
    """Build a dependency that authorizes the operator for the path ``tenant_id``.

    A missing grant and an insufficient role both return the same ``404`` as a
    missing resource, so tenant IDs cannot be enumerated. The audit log keeps
    the real reason.
    """

    def dependency(
        request: Request,
        tenant_id: Annotated[str, Path(pattern=TENANT_ID_PATTERN)],
        principal: Annotated[AuthenticatedOperatorPrincipal, Depends(get_authenticated_operator)],
        session: Annotated[Session, Depends(get_database_session)],
    ) -> OperatorTenantContext:
        decision = _authenticator(request, session).authorize_tenant(
            principal,
            tenant_id,
            minimum_role,
            request_id=get_request_id(request),
            request_method=request.method,
            request_path=request.url.path,
        )
        if not decision.authorized or decision.context is None:
            raise HTTPException(status_code=404, detail=NOT_FOUND)
        return decision.context

    setattr(dependency, TENANT_GUARD_ATTRIBUTE, minimum_role)
    dependency.__name__ = f"require_tenant_role_{minimum_role.value}"
    return dependency
