from __future__ import annotations

import base64
import hashlib
import json
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import jwt
import pytest
from correlis_api import oidc as oidc_module
from correlis_api.app import create_app
from correlis_api.oidc import LoginStateCodec, OidcClient, OidcError, safe_next_path
from correlis_api.settings import Settings
from correlis_store import (
    OidcIdentityAlreadyLinked,
    OperatorRepository,
    OperatorRole,
    OperatorSessionRepository,
)
from correlis_store.models import Base, OperatorAuthEventRecord
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session, sessionmaker

from services.api.src.correlis_api import admin

PEPPER = "non-production-test-pepper-value-32-bytes"
ISSUER = "https://idp.example"
CLIENT_ID = "correlis-web"
REDIRECT = "https://testserver/auth/callback"
SCENARIOS = Path(__file__).parents[1] / "scenarios"
ALEMBIC_CONFIG = Path(__file__).parents[1] / "alembic.ini"


class MockProvider:
    """A minimal OIDC provider: discovery, JWKS, and a PKCE-enforcing token endpoint."""

    def __init__(self, client_secret: str | None = None):
        self.client_secret = client_secret
        self.keys = {"k1": rsa.generate_private_key(public_exponent=65537, key_size=2048)}
        self.active_kid = "k1"
        self.codes: dict[str, dict] = {}
        self.claim_overrides: dict = {}
        self.header_overrides: dict = {}
        self.signing_override = None
        self.requests: list[tuple[str, str]] = []

    def rotate(self, kid: str) -> None:
        self.keys[kid] = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.active_kid = kid

    def jwks(self) -> dict:
        keys = []
        for kid, key in self.keys.items():
            jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key()))
            keys.append({**jwk, "kid": kid, "use": "sig", "alg": "RS256"})
        return {"keys": keys}

    def authorize(self, location: str, subject: str) -> str:
        params = {k: v[0] for k, v in parse_qs(urlparse(location).query).items()}
        assert params["response_type"] == "code"
        assert params["client_id"] == CLIENT_ID
        assert params["redirect_uri"] == REDIRECT
        assert params["code_challenge_method"] == "S256"
        code = f"code-{len(self.codes)}"
        self.codes[code] = {**params, "sub": subject}
        return code

    def id_token(self, request: dict) -> str:
        now = int(time.time())
        claims = {
            "iss": ISSUER,
            "aud": CLIENT_ID,
            "sub": request["sub"],
            "nonce": request["nonce"],
            "iat": now,
            "exp": now + 300,
            **self.claim_overrides,
        }
        claims = {k: v for k, v in claims.items() if v is not None}
        if self.signing_override is not None:
            return self.signing_override(claims)
        headers = {"kid": self.active_kid, **self.header_overrides}
        return jwt.encode(claims, self.keys[self.active_kid], algorithm="RS256", headers=headers)

    def fetch(self, method, url, headers, body):
        self.requests.append((method, url))
        if url == f"{ISSUER}/.well-known/openid-configuration":
            return 200, json.dumps(
                {
                    "issuer": ISSUER,
                    "authorization_endpoint": f"{ISSUER}/authorize",
                    "token_endpoint": f"{ISSUER}/token",
                    "jwks_uri": f"{ISSUER}/jwks",
                }
            ).encode()
        if url == f"{ISSUER}/jwks":
            return 200, json.dumps(self.jwks()).encode()
        if url == f"{ISSUER}/token" and method == "POST":
            form = {k: v[0] for k, v in parse_qs(body.decode()).items()}
            request = self.codes.pop(form.get("code"), None)
            if request is None or form.get("grant_type") != "authorization_code":
                return 400, b'{"error":"invalid_grant"}'
            challenge = (
                base64.urlsafe_b64encode(hashlib.sha256(form["code_verifier"].encode()).digest())
                .decode()
                .rstrip("=")
            )
            if challenge != request["code_challenge"] or form["redirect_uri"] != REDIRECT:
                return 400, b'{"error":"invalid_grant"}'
            if self.client_secret:
                expected = base64.b64encode(f"{CLIENT_ID}:{self.client_secret}".encode()).decode()
                if headers.get("Authorization") != f"Basic {expected}":
                    return 401, b'{"error":"invalid_client"}'
            elif form.get("client_id") != CLIENT_ID:
                return 401, b'{"error":"invalid_client"}'
            return 200, json.dumps({"id_token": self.id_token(request)}).encode()
        return 404, b"{}"


def _settings(**overrides) -> Settings:
    values = {
        "scenario_dir": SCENARIOS,
        "alembic_config_path": ALEMBIC_CONFIG,
        "credential_pepper": PEPPER,
        "oidc_issuer": ISSUER,
        "oidc_client_id": CLIENT_ID,
        "oidc_redirect_uri": REDIRECT,
    }
    values.update(overrides)
    return Settings(**values)


@pytest.fixture
def env(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'oidc.sqlite'}", future=True)
    Base.metadata.create_all(engine)
    sf = sessionmaker(bind=engine, class_=Session, expire_on_commit=False, future=True)
    operators = OperatorRepository(sf)
    operators.create_operator(operator_id="ada", display_name="Ada Analyst")
    operators.grant_tenant_role("ada", "tenant-a", OperatorRole.ANALYST, granted_by="test")
    OperatorSessionRepository(sf).link_oidc_identity(
        "ada", issuer=ISSUER, subject="user-ada", linked_by="test"
    )
    provider = MockProvider()
    app = create_app(_settings(), engine=engine)
    with TestClient(app, base_url="https://testserver") as client:
        app.state.oidc_client.fetch = provider.fetch
        yield client, sf, provider, app


def _sign_in(client, provider, subject="user-ada", next_path="/api/v1/operators/me"):
    login = client.get("/auth/login", params={"next": next_path}, follow_redirects=False)
    assert login.status_code == 302, login.text
    code = provider.authorize(login.headers["location"], subject)
    state = parse_qs(urlparse(login.headers["location"]).query)["state"][0]
    return client.get(
        "/auth/callback", params={"code": code, "state": state}, follow_redirects=False
    )


def _events(sf, reason=None):
    with sf() as s:
        rows = s.scalars(select(OperatorAuthEventRecord)).all()
    return [r for r in rows if reason is None or r.reason_code == reason]


def test_sign_in_sets_hardened_cookies_and_authenticates(env):
    client, sf, provider, _ = env
    callback = _sign_in(client, provider)
    assert callback.status_code == 303
    assert callback.headers["location"] == "/api/v1/operators/me"
    cookies = callback.headers.get_list("set-cookie")
    session_cookie = next(c for c in cookies if c.startswith("__Host-correlis_session="))
    csrf_cookie = next(c for c in cookies if c.startswith("__Host-correlis_csrf="))
    for attribute in ("Secure", "Path=/", "SameSite=lax"):
        assert attribute in session_cookie and attribute in csrf_cookie
    assert "HttpOnly" in session_cookie and "HttpOnly" not in csrf_cookie
    assert any(c.startswith("correlis_oidc_login=") and "Max-Age=0" in c for c in cookies)

    me = client.get("/api/v1/operators/me")
    assert me.status_code == 200
    assert me.json()["operator_id"] == "ada"
    session = client.get("/auth/session").json()
    assert session["authentication"] == "session"
    assert session["csrf_token"] == client.cookies.get("__Host-correlis_csrf")
    assert datetime.fromisoformat(session["expires_at"]) > datetime.now(UTC)
    assert _events(sf, "oidc_login_succeeded")[0].operator_id == "ada"
    assert _events(sf, "session_authenticated")
    for event in _events(sf):
        assert "correlis_sess_v1" not in json.dumps([str(v) for v in vars(event).values()])


def test_csrf_is_required_for_cookie_authenticated_changes(env):
    client, sf, provider, _ = env
    _sign_in(client, provider)
    csrf = client.cookies.get("__Host-correlis_csrf")
    action_url = (
        "/api/v1/tenants/tenant-a/relationship-projections/1/relationships/" + "0" * 32 + "/actions"
    )
    body = {"type": "confirm_relationship", "reason": "x"}
    assert client.post(action_url, json=body).status_code == 403
    assert client.post(action_url, json=body, headers={"X-CSRF-Token": "f" * 64}).json()["detail"][
        "code"
    ] == ("csrf_token_invalid")
    assert client.post(action_url, json=body, headers={"X-CSRF-Token": csrf}).status_code == 404

    assert client.post("/auth/logout").status_code == 403
    session_token = client.cookies.get("__Host-correlis_session")
    logout = client.post("/auth/logout", headers={"X-CSRF-Token": csrf})
    assert logout.status_code == 204
    client.cookies.set("__Host-correlis_session", session_token, domain="testserver.local")
    assert client.get("/api/v1/operators/me").status_code == 401
    assert _events(sf, "session_revoked")


def test_bearer_tokens_take_precedence_and_need_no_csrf(env):
    client, sf, provider, _ = env
    _sign_in(client, provider)
    token = OperatorRepository(sf).issue_credential("ada", name="cli", pepper=PEPPER).token
    session = client.get("/auth/session", headers={"Authorization": f"Bearer {token}"}).json()
    assert session == {
        "operator_id": "ada",
        "display_name": "Ada Analyst",
        "authentication": "bearer",
        "csrf_token": None,
        "expires_at": None,
    }
    logout = client.post("/auth/logout", headers={"Authorization": f"Bearer {token}"})
    assert logout.status_code == 400 and logout.json()["detail"]["code"] == "not_a_session"


def test_unlinked_and_disabled_identities_are_refused(env):
    client, sf, provider, _ = env
    unknown = _sign_in(client, provider, subject="someone-else")
    assert unknown.status_code == 403
    assert unknown.json()["detail"]["code"] == "oidc_identity_not_linked"
    assert "__Host-correlis_session" not in client.cookies
    assert _events(sf, "oidc_identity_not_linked")

    _sign_in(client, provider)
    assert client.get("/api/v1/operators/me").status_code == 200
    OperatorRepository(sf).disable_operator("ada")
    assert client.get("/api/v1/operators/me").status_code == 401, "disabling ends sessions"
    client.cookies.clear()
    disabled = _sign_in(client, provider)
    assert disabled.status_code == 403
    assert disabled.json()["detail"]["code"] == "operator_disabled"


def test_callback_rejects_bad_state_and_provider_errors(env):
    client, sf, provider, _ = env
    no_cookie = client.get("/auth/callback", params={"code": "c", "state": "s"})
    assert no_cookie.json()["detail"]["code"] == "oidc_state_invalid"
    login = client.get("/auth/login", follow_redirects=False)
    code = provider.authorize(login.headers["location"], "user-ada")
    wrong_state = client.get("/auth/callback", params={"code": code, "state": "forged"})
    assert wrong_state.status_code == 400
    assert wrong_state.json()["detail"]["code"] == "oidc_state_invalid"
    state = parse_qs(urlparse(login.headers["location"]).query)["state"][0]
    denied = client.get("/auth/callback", params={"error": "access_denied", "state": state})
    assert denied.json()["detail"]["code"] == "oidc_provider_error"
    replay = client.get("/auth/callback", params={"code": "unknown", "state": state})
    assert replay.json()["detail"]["code"] == "oidc_token_exchange_failed"
    assert len(_events(sf, "oidc_login_failed")) == 4


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        ({"nonce": "other"}, "nonce"),
        ({"aud": "someone-else"}, "audience"),
        ({"iss": "https://evil.example"}, "issuer"),
        ({"exp": int(time.time()) - 600}, "expired"),
        ({"sub": None}, "sub"),
        ({"aud": [CLIENT_ID, "other"]}, "azp"),
    ],
)
def test_invalid_id_tokens_are_rejected(env, overrides, message):
    client, _, provider, _ = env
    provider.claim_overrides = overrides
    response = _sign_in(client, provider)
    assert response.status_code == 400
    detail = response.json()["detail"]
    assert detail["code"] == "oidc_token_invalid"
    assert message in detail["message"].lower()


def test_unsigned_and_symmetric_tokens_are_rejected(env):
    client, _, provider, _ = env
    provider.signing_override = lambda claims: jwt.encode(claims, key=None, algorithm="none")
    assert _sign_in(client, provider).json()["detail"]["code"] == "oidc_token_invalid"
    public_pem = provider.jwks()["keys"][0]["n"]
    provider.signing_override = lambda claims: jwt.encode(claims, public_pem, algorithm="HS256")
    response = _sign_in(client, provider)
    assert response.json()["detail"]["code"] == "oidc_token_invalid"
    assert "not allowed" in response.json()["detail"]["message"]


def test_signing_key_rotation_refreshes_jwks(env):
    client, _, provider, _ = env
    assert _sign_in(client, provider).status_code == 303
    client.cookies.clear()
    provider.rotate("k2")
    assert _sign_in(client, provider).status_code == 303
    jwks_fetches = [url for _, url in provider.requests if url.endswith("/jwks")]
    assert len(jwks_fetches) == 2


def test_confidential_client_uses_basic_auth(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'c.sqlite'}", future=True)
    Base.metadata.create_all(engine)
    sf = sessionmaker(bind=engine, class_=Session, expire_on_commit=False, future=True)
    OperatorRepository(sf).create_operator(operator_id="ada", display_name="Ada")
    OperatorSessionRepository(sf).link_oidc_identity(
        "ada", issuer=ISSUER, subject="user-ada", linked_by="t"
    )
    provider = MockProvider(client_secret="s3cret")
    app = create_app(_settings(oidc_client_secret="s3cret"), engine=engine)
    with TestClient(app, base_url="https://testserver") as client:
        app.state.oidc_client.fetch = provider.fetch
        assert _sign_in(client, provider).status_code == 303
        app.state.oidc_client.client_secret = "wrong"
        client.cookies.clear()
        assert _sign_in(client, provider).json()["detail"]["code"] == ("oidc_token_exchange_failed")


def test_open_redirects_are_neutralized(env):
    client, _, provider, _ = env
    for unsafe in ("//evil.example/x", "https://evil.example", "/\\evil.example", "relative"):
        client.cookies.clear()
        assert _sign_in(client, provider, next_path=unsafe).headers["location"] == "/"
    assert safe_next_path("/api/v1/operators/me?x=1") == "/api/v1/operators/me?x=1"
    assert safe_next_path("/ok\n") == "/"


def test_sign_in_not_configured(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'n.sqlite'}", future=True)
    Base.metadata.create_all(engine)
    app = create_app(
        _settings(oidc_issuer=None, oidc_client_id=None, oidc_redirect_uri=None), engine=engine
    )
    with TestClient(app, base_url="https://testserver") as client:
        response = client.get("/auth/login", follow_redirects=False)
    assert response.status_code == 404
    assert response.json()["detail"]["code"] == "oidc_not_configured"


def test_oidc_settings_validation():
    with pytest.raises(ValueError, match="CORRELIS_OIDC_CLIENT_ID"):
        _settings(oidc_client_id=None)
    with pytest.raises(ValueError, match="https"):
        _settings(oidc_issuer="http://idp.example")
    with pytest.raises(ValueError, match="openid"):
        _settings(oidc_scopes="profile")
    with pytest.raises(ValueError, match="SESSION_LIFETIME"):
        _settings(session_lifetime_minutes=1)
    loopback = _settings(
        oidc_issuer="http://127.0.0.1:9000", oidc_redirect_uri="http://localhost:8080/auth/callback"
    )
    assert loopback.oidc_enabled
    assert not Settings().oidc_enabled


def test_discovery_issuer_must_match_and_login_state_expires():
    provider = MockProvider()

    def wrong_issuer(method, url, headers, body):
        status, data = provider.fetch(method, url, headers, body)
        if url.endswith("openid-configuration"):
            data = json.dumps({**json.loads(data), "issuer": "https://other.example"}).encode()
        return status, data

    client = OidcClient(
        issuer=ISSUER, client_id=CLIENT_ID, redirect_uri=REDIRECT, fetch=wrong_issuer
    )
    with pytest.raises(OidcError, match="issuer"):
        client.metadata()

    now = [1000.0]
    codec = LoginStateCodec(PEPPER, clock=lambda: now[0])
    value = codec.encode(state="s", nonce="n", verifier="v", next_path="/")
    assert codec.decode(value)["state"] == "s"
    now[0] += oidc_module.LOGIN_STATE_TTL_SECONDS + 1
    with pytest.raises(OidcError, match="expired"):
        codec.decode(value)
    with pytest.raises(OidcError):
        LoginStateCodec("another-pepper-value-that-is-long-enough!!").decode(value)


def test_session_repository_and_cli(env, monkeypatch, capsys):
    client, sf, provider, _ = env
    sessions = OperatorSessionRepository(sf)
    with pytest.raises(OidcIdentityAlreadyLinked):
        sessions.link_oidc_identity("ada", issuer=ISSUER, subject="user-ada", linked_by="t")
    with pytest.raises(ValueError):
        sessions.create_session("ada", pepper=PEPPER, lifetime=timedelta(days=31))

    expired = OperatorSessionRepository(
        sf, now=lambda: datetime.now(UTC) - timedelta(hours=2)
    ).create_session("ada", pepper=PEPPER, lifetime=timedelta(hours=1))
    client.cookies.set("__Host-correlis_session", expired.token, domain="testserver.local")
    assert client.get("/api/v1/operators/me").status_code == 401
    assert _events(sf, "session_expired")

    class Handle:
        def dispose(self):
            pass

    monkeypatch.setattr(admin, "_session_resources", lambda: (Handle(), sf))
    _sign_in(client, provider)
    assert admin.main(["operator-sessions", "list", "--operator-id", "ada"]) == 0
    listed = json.loads(capsys.readouterr().out)
    assert len(listed) == 2 and all("token" not in s for s in listed)
    assert admin.main(["operator-sessions", "revoke-all", "--operator-id", "ada"]) == 0
    assert json.loads(capsys.readouterr().out) == {"revoked": 2}, "live and expired sessions"
    assert client.get("/api/v1/operators/me").status_code == 401

    assert (
        admin.main(
            [
                "operators",
                "link-oidc",
                "--operator-id",
                "ada",
                "--issuer",
                ISSUER,
                "--subject",
                "s2",
            ]
        )
        == 0
    )
    capsys.readouterr()
    assert admin.main(["operators", "show", "--operator-id", "ada"]) == 0
    shown = json.loads(capsys.readouterr().out)
    assert sorted(i["subject"] for i in shown["oidc_identities"]) == ["s2", "user-ada"]
    client.cookies.clear()
    _sign_in(client, provider)
    assert (
        admin.main(["operators", "unlink-oidc", "--issuer", ISSUER, "--subject", "user-ada"]) == 0
    )
    assert client.get("/api/v1/operators/me").status_code == 401, "unlinking revokes sessions"
    client.cookies.clear()
    assert _sign_in(client, provider).status_code == 403
