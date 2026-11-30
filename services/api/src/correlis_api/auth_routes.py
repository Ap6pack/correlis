"""Browser sign-in for operators via OpenID Connect.

``GET /auth/login`` starts the authorization-code flow with PKCE; ``GET
/auth/callback`` validates the provider's response, maps the identity to a
pre-linked operator, and sets an HttpOnly session cookie plus a readable CSRF
cookie. Unknown identities are refused. Cookie-authenticated unsafe requests must
echo the CSRF token in ``X-CSRF-Token`` (enforced in ``operator_auth``).
"""

from __future__ import annotations

import hmac
import secrets
from datetime import UTC, datetime, timedelta
from typing import Annotated

from correlis_store import (
    AuthenticatedOperatorPrincipal,
    OperatorAuthenticator,
    OperatorAuthReasonCode,
    OperatorDisabled,
    OperatorSessionRepository,
)
from correlis_store.credential_security import session_csrf_token
from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from fastapi.responses import RedirectResponse
from pydantic import BaseModel
from sqlalchemy.orm import Session

from .dependencies import get_database_session
from .oidc import (
    LOGIN_STATE_TTL_SECONDS,
    LoginStateCodec,
    OidcClient,
    OidcError,
    new_pkce_pair,
    safe_next_path,
)
from .operator_auth import get_authenticated_operator
from .request_context import get_request_id
from .session_cookies import csrf_cookie_name, session_cookie_name

router = APIRouter(prefix="/auth", tags=["operator-sign-in"])

LOGIN_COOKIE = "correlis_oidc_login"


def install_oidc(state, settings) -> None:
    """Attach an OIDC client to ``app.state`` when sign-in is configured."""

    state.oidc_client = (
        OidcClient(
            issuer=settings.oidc_issuer,
            client_id=settings.oidc_client_id,
            client_secret=settings.oidc_client_secret,
            redirect_uri=settings.oidc_redirect_uri,
            scopes=settings.oidc_scopes,
        )
        if settings.oidc_enabled
        else None
    )


def _oidc(request: Request) -> OidcClient:
    client = getattr(request.app.state, "oidc_client", None)
    if client is None:
        raise HTTPException(
            status_code=404,
            detail={"code": "oidc_not_configured", "message": "Browser sign-in is not configured."},
        )
    return client


def _error(status: int, code: str, message: str) -> HTTPException:
    return HTTPException(status_code=status, detail={"code": code, "message": message})


def _cookie_args(settings, *, path: str = "/") -> dict:
    return {"secure": settings.session_cookie_secure, "samesite": "lax", "path": path}


@router.get("/login")
def login(request: Request, next: Annotated[str | None, Query(max_length=2048)] = None):
    client = _oidc(request)
    settings = request.app.state.settings
    state, nonce = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    verifier, challenge = new_pkce_pair()
    try:
        location = client.authorization_url(state=state, nonce=nonce, code_challenge=challenge)
    except OidcError as exc:
        raise _error(502, exc.code, str(exc)) from exc
    response = RedirectResponse(location, status_code=302)
    response.set_cookie(
        LOGIN_COOKIE,
        LoginStateCodec(settings.credential_pepper).encode(
            state=state, nonce=nonce, verifier=verifier, next_path=safe_next_path(next)
        ),
        max_age=LOGIN_STATE_TTL_SECONDS,
        httponly=True,
        **_cookie_args(settings, path="/auth"),
    )
    response.headers["Cache-Control"] = "no-store"
    return response


@router.get("/callback")
def callback(
    request: Request,
    session: Annotated[Session, Depends(get_database_session)],
    code: Annotated[str | None, Query(max_length=4096)] = None,
    state: Annotated[str | None, Query(max_length=512)] = None,
    error: Annotated[str | None, Query(max_length=256)] = None,
):
    client = _oidc(request)
    settings = request.app.state.settings
    authenticator = OperatorAuthenticator(session, settings.credential_pepper)
    audit = {
        "request_id": get_request_id(request),
        "request_method": request.method,
        "request_path": request.url.path,
    }

    def fail(status: int, code: str, message: str, operator_id: str | None = None):
        reason = (
            OperatorAuthReasonCode.OIDC_IDENTITY_NOT_LINKED
            if code == "oidc_identity_not_linked"
            else OperatorAuthReasonCode.OIDC_LOGIN_FAILED
        )
        authenticator.record_login(reason, operator_id=operator_id, session_id=None, **audit)
        raise _error(status, code, message)

    try:
        pending = LoginStateCodec(settings.credential_pepper).decode(
            request.cookies.get(LOGIN_COOKIE)
        )
    except OidcError as exc:
        fail(400, exc.code, str(exc))
    if not state or not hmac.compare_digest(state, str(pending["state"])):
        fail(400, "oidc_state_invalid", "sign-in state does not match")
    if error:
        fail(400, "oidc_provider_error", "the identity provider returned an error")
    if not code:
        fail(400, "oidc_code_missing", "the authorization code is missing")
    try:
        tokens = client.exchange_code(code=code, code_verifier=str(pending["verifier"]))
        claims = client.verify_id_token(tokens["id_token"], nonce=str(pending["nonce"]))
    except OidcError as exc:
        fail(400, exc.code, str(exc))

    sessions = OperatorSessionRepository(session)
    operator_id = sessions.resolve_oidc_identity(issuer=claims["iss"], subject=claims["sub"])
    if operator_id is None:
        fail(403, "oidc_identity_not_linked", "this identity is not linked to a Correlis operator")
    try:
        issued = sessions.create_session(
            operator_id,
            pepper=settings.credential_pepper,
            lifetime=timedelta(minutes=settings.session_lifetime_minutes),
            oidc_issuer=claims["iss"],
            oidc_subject=claims["sub"],
        )
    except OperatorDisabled:
        fail(403, "operator_disabled", "the linked operator is disabled", operator_id)
    authenticator.record_login(
        OperatorAuthReasonCode.OIDC_LOGIN_SUCCEEDED,
        operator_id=operator_id,
        session_id=issued.session.session_id,
        **audit,
    )

    response = RedirectResponse(str(pending["next"]), status_code=303)
    max_age = settings.session_lifetime_minutes * 60
    response.set_cookie(
        session_cookie_name(settings),
        issued.token,
        max_age=max_age,
        httponly=True,
        **_cookie_args(settings),
    )
    response.set_cookie(
        csrf_cookie_name(settings),
        issued.csrf_token,
        max_age=max_age,
        httponly=False,
        **_cookie_args(settings),
    )
    response.delete_cookie(LOGIN_COOKIE, **_cookie_args(settings, path="/auth"))
    response.headers["Cache-Control"] = "no-store"
    return response


class SessionResponse(BaseModel):
    operator_id: str
    display_name: str
    authentication: str
    csrf_token: str | None
    expires_at: datetime | None


def _session_expiry(session: Session, principal: AuthenticatedOperatorPrincipal):
    from correlis_store.models import OperatorSessionRecord

    record = session.get(OperatorSessionRecord, principal.credential_id)
    if record is None:
        return None
    expires = record.expires_at
    return expires if expires.tzinfo else expires.replace(tzinfo=UTC)


@router.get("/session", response_model=SessionResponse)
def current_session(
    request: Request,
    principal: Annotated[AuthenticatedOperatorPrincipal, Depends(get_authenticated_operator)],
    session: Annotated[Session, Depends(get_database_session)],
    response: Response,
) -> SessionResponse:
    """Describe the caller's authentication; browsers read their CSRF token here."""

    response.headers["Cache-Control"] = "no-store"
    via_session = getattr(request.state, "operator_auth_method", None) == "session"
    settings = request.app.state.settings
    return SessionResponse(
        operator_id=principal.operator_id,
        display_name=principal.display_name,
        authentication="session" if via_session else "bearer",
        csrf_token=(
            session_csrf_token(
                pepper=settings.credential_pepper, session_id=principal.credential_id
            )
            if via_session
            else None
        ),
        expires_at=_session_expiry(session, principal) if via_session else None,
    )


@router.post("/logout", status_code=204)
def logout(
    request: Request,
    principal: Annotated[AuthenticatedOperatorPrincipal, Depends(get_authenticated_operator)],
    session: Annotated[Session, Depends(get_database_session)],
) -> Response:
    """Revoke the current browser session (CSRF token required) and clear its cookies."""

    if getattr(request.state, "operator_auth_method", None) != "session":
        raise _error(400, "not_a_session", "logout applies only to browser sessions")
    OperatorSessionRepository(session).revoke_session(principal.credential_id)
    settings = request.app.state.settings
    response = Response(status_code=204)
    response.delete_cookie(session_cookie_name(settings), **_cookie_args(settings))
    response.delete_cookie(csrf_cookie_name(settings), **_cookie_args(settings))
    return response
