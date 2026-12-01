"""The `make try` helpers: the local test sign-in server and the .env loader."""

from __future__ import annotations

import importlib.util
import os
import socket
import sys
import urllib.request
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlencode, urlparse
from urllib.request import HTTPRedirectHandler, build_opener

import pytest
from correlis_api.app import create_app
from correlis_api.settings import Settings
from correlis_store import OperatorRepository, OperatorRole
from correlis_store.models import Base
from correlis_store.operator_sessions import OperatorSessionRepository
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

ROOT = Path(__file__).parents[1]
PEPPER = "non-production-test-pepper-value-32-bytes"


def _load(name: str):
    spec = importlib.util.spec_from_file_location(
        f"correlis_{name}", ROOT / "scripts" / f"{name}.py"
    )
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


dev_idp = _load("dev_idp")
try_local = _load("try_local")


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


_opener = build_opener(_NoRedirect)


def _get(url: str):
    try:
        with _opener.open(url, timeout=5) as response:
            return response.status, dict(response.headers), response.read().decode()
    except HTTPError as exc:
        return exc.code, dict(exc.headers), exc.read().decode()


@pytest.fixture
def idp():
    provider = dev_idp.start_dev_idp(
        [
            dev_idp.DevAccount("demo-analyst", "Demo Analyst", "analyst"),
            dev_idp.DevAccount("demo-admin", "Demo <Admin>", "admin"),
        ],
        port=_free_port(),
    )
    yield provider
    provider.stop()


def test_refuses_to_listen_beyond_loopback():
    for host in ("0.0.0.0", "192.0.2.1", "example.com"):
        with pytest.raises(ValueError, match="loopback"):
            dev_idp.start_dev_idp([], host=host, port=_free_port())


def test_full_browser_sign_in_through_the_test_provider(idp, tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'try.sqlite'}", future=True)
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, class_=Session, expire_on_commit=False, future=True)
    operators = OperatorRepository(factory)
    operators.create_operator(operator_id="demo-analyst", display_name="Demo Analyst")
    operators.grant_tenant_role("demo-analyst", "demo", OperatorRole.ANALYST, granted_by="t")
    OperatorSessionRepository(factory).link_oidc_identity(
        "demo-analyst", issuer=idp.issuer, subject="demo-analyst", linked_by="t"
    )
    settings = Settings(
        scenario_dir=ROOT / "scenarios",
        alembic_config_path=ROOT / "alembic.ini",
        credential_pepper=PEPPER,
        oidc_issuer=idp.issuer,
        oidc_client_id="correlis-local-try",
        oidc_redirect_uri="http://localhost:8080/auth/callback",
        session_cookie_secure=False,
    )
    with TestClient(
        create_app(settings, engine=engine), base_url="http://localhost:8080"
    ) as client:
        login = client.get("/auth/login", follow_redirects=False)
        assert login.status_code in (302, 303)
        authorize = login.headers["location"]
        assert authorize.startswith(f"{idp.issuer}/authorize?")

        status, headers, page = _get(authorize)
        assert status == 200 and "Local test sign-in" in page
        assert "Demo &lt;Admin&gt;" in page and "<Admin>" not in page, "names are escaped"
        assert headers["X-Frame-Options"] == "DENY"

        query = {k: v[0] for k, v in parse_qs(urlparse(authorize).query).items()}
        status, _, _ = _get(f"{idp.issuer}/choose?" + urlencode({**query, "subject": "nobody"}))
        assert status == 400, "unknown accounts are refused"
        status, headers, _ = _get(
            f"{idp.issuer}/choose?" + urlencode({**query, "subject": "demo-analyst"})
        )
        assert status == 302
        callback = urlparse(headers["Location"])
        code = parse_qs(callback.query)["code"][0]

        signed_in = client.get(f"{callback.path}?{callback.query}", follow_redirects=False)
        assert signed_in.status_code in (302, 303), signed_in.text
        session = client.get("/auth/session")
        assert session.status_code == 200
        assert session.json()["operator_id"] == "demo-analyst"

        replay = client.get(
            f"/auth/callback?code={code}&state={query['state']}", follow_redirects=False
        )
        assert replay.status_code >= 400, "a code is accepted once"


def test_rejects_non_loopback_redirects_and_bad_pkce(idp):
    base = {
        "client_id": "c",
        "state": "s",
        "nonce": "n",
        "code_challenge": "x" * 43,
        "code_challenge_method": "S256",
        "response_type": "code",
    }
    evil = urlencode({**base, "redirect_uri": "https://attacker.example/cb"})
    assert _get(f"{idp.issuer}/authorize?{evil}")[0] == 400
    assert _get(f"{idp.issuer}/choose?{evil}&subject=demo-analyst")[0] == 400

    good = {
        **base,
        "redirect_uri": "http://localhost:8080/auth/callback",
        "subject": "demo-analyst",
    }
    _, headers, _ = _get(f"{idp.issuer}/choose?{urlencode(good)}")
    code = parse_qs(urlparse(headers["Location"]).query)["code"][0]
    token_url = f"{idp.issuer}/token"
    with pytest.raises(HTTPError) as bad:
        urllib.request.urlopen(
            urllib.request.Request(
                token_url, data=urlencode({"code": code, "code_verifier": "wrong"}).encode()
            ),
            timeout=5,
        )
    assert bad.value.code == 400, "a wrong PKCE verifier is refused"
    with pytest.raises(HTTPError) as again:
        urllib.request.urlopen(
            urllib.request.Request(
                token_url, data=urlencode({"code": code, "code_verifier": "x"}).encode()
            ),
            timeout=5,
        )
    assert again.value.code == 400, "a code cannot be retried after a failed exchange"


def test_env_file_fills_only_missing_settings(tmp_path, monkeypatch):
    env = tmp_path / ".env"
    env.write_text("# comment\nCORRELIS_A=from-file\nCORRELIS_B=from-file\n\nNOT_A_SETTING\n")
    monkeypatch.delenv("CORRELIS_A", raising=False)
    monkeypatch.setenv("CORRELIS_B", "already-set")
    try_local.load_env_file(env)
    assert os.environ["CORRELIS_A"] == "from-file"
    assert os.environ["CORRELIS_B"] == "already-set"
    try_local.load_env_file(tmp_path / "missing")
