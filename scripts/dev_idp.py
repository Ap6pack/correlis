"""A local-only OpenID Connect provider so the web app can be tried without a real one.

``make try`` starts this on 127.0.0.1. It shows a page listing local test accounts; picking
one signs the browser in as that account through the same OpenID Connect flow, with PKCE,
state, and nonce, that Correlis uses with a real identity provider. It keeps nothing on disk
and generates a new signing key each time it starts.

It has no passwords and trusts anyone who can reach it, so it refuses to listen on anything
but the loopback interface. Never use it for a real deployment: configure your
organisation's identity provider instead (see docs/DEPLOYMENT.md).
"""

from __future__ import annotations

import base64
import hashlib
import html
import json
import secrets
import threading
import time
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from ipaddress import ip_address
from urllib.parse import parse_qs, urlencode, urlparse

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

CODE_LIFETIME_SECONDS = 60


@dataclass(frozen=True)
class DevAccount:
    subject: str
    display_name: str
    description: str


@dataclass
class DevIdentityProvider:
    server: ThreadingHTTPServer
    issuer: str
    thread: threading.Thread

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()


def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ip_address(host).is_loopback
    except ValueError:
        return False


def start_dev_idp(
    accounts: list[DevAccount], *, host: str = "127.0.0.1", port: int = 9100
) -> DevIdentityProvider:
    """Start the provider in a background thread and return it."""

    if not _is_loopback(host):
        raise ValueError("the local test sign-in server only listens on a loopback address")
    issuer = f"http://{host}:{port}"
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    kid = secrets.token_hex(8)
    codes: dict[str, tuple[float, dict[str, str], str]] = {}
    lock = threading.Lock()
    by_subject = {a.subject: a for a in accounts}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args) -> None:
            pass

        def _send(self, status: int, body: bytes, content_type: str) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Frame-Options", "DENY")
            self.end_headers()
            self.wfile.write(body)

        def _json(self, status: int, payload: dict) -> None:
            self._send(status, json.dumps(payload).encode(), "application/json")

        def do_GET(self) -> None:
            url = urlparse(self.path)
            query = {k: v[0] for k, v in parse_qs(url.query).items()}
            if url.path == "/.well-known/openid-configuration":
                return self._json(
                    200,
                    {
                        "issuer": issuer,
                        "authorization_endpoint": f"{issuer}/authorize",
                        "token_endpoint": f"{issuer}/token",
                        "jwks_uri": f"{issuer}/jwks",
                        "response_types_supported": ["code"],
                        "subject_types_supported": ["public"],
                        "id_token_signing_alg_values_supported": ["RS256"],
                        "code_challenge_methods_supported": ["S256"],
                    },
                )
            if url.path == "/jwks":
                jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key()))
                return self._json(
                    200, {"keys": [{**jwk, "kid": kid, "alg": "RS256", "use": "sig"}]}
                )
            if url.path == "/authorize":
                required = ("client_id", "redirect_uri", "state", "nonce", "code_challenge")
                if any(not query.get(name) for name in required) or not _is_loopback(
                    urlparse(query["redirect_uri"]).hostname or ""
                ):
                    return self._send(400, b"Invalid sign-in request.", "text/plain; charset=utf-8")
                return self._send(200, self._chooser(query).encode(), "text/html; charset=utf-8")
            if url.path == "/choose":
                return self._issue_code(query)
            return self._json(404, {"error": "not_found"})

        def _chooser(self, query: dict[str, str]) -> str:
            hidden = "".join(
                f'<input type="hidden" name="{html.escape(k)}" value="{html.escape(v)}">'
                for k, v in query.items()
            )
            buttons = "".join(
                f'<p><button name="subject" value="{html.escape(a.subject)}">'
                f"{html.escape(a.display_name)}</button><br><small>{html.escape(a.description)}"
                "</small></p>"
                for a in accounts
            )
            return (
                "<!doctype html><html lang=en><head><meta charset=utf-8>"
                "<meta name=viewport content='width=device-width, initial-scale=1'>"
                "<title>Local test sign-in</title><style>body{font-family:system-ui,sans-serif;"
                "max-width:32rem;margin:3rem auto;padding:0 1rem;color:#1b1f24}"
                "button{font:inherit;padding:.5rem 1rem;cursor:pointer}"
                "small{color:#5b6470}</style></head><body>"
                "<h1>Local test sign-in</h1><p>This page is part of <code>make try</code>. It lets "
                "you sign in to Correlis on this computer without a real identity provider. "
                "Choose who to be:</p>"
                f'<form method="get" action="/choose">{hidden}{buttons}</form>'
                "<p><small>Real deployments sign in through your organisation's identity "
                "provider instead.</small></p></body></html>"
            )

        def _issue_code(self, query: dict[str, str]) -> None:
            account = by_subject.get(query.get("subject", ""))
            redirect = query.get("redirect_uri", "")
            if account is None or not _is_loopback(urlparse(redirect).hostname or ""):
                return self._send(400, b"Unknown account.", "text/plain; charset=utf-8")
            code = secrets.token_urlsafe(24)
            with lock:
                codes[code] = (time.time() + CODE_LIFETIME_SECONDS, query, account.subject)
            self.send_response(302)
            self.send_header(
                "Location", redirect + "?" + urlencode({"code": code, "state": query["state"]})
            )
            self.end_headers()

        def do_POST(self) -> None:
            if urlparse(self.path).path != "/token":
                return self._json(404, {"error": "not_found"})
            length = int(self.headers.get("Content-Length") or 0)
            form = {k: v[0] for k, v in parse_qs(self.rfile.read(length).decode()).items()}
            with lock:
                entry = codes.pop(form.get("code", ""), None)
            if entry is None or entry[0] < time.time():
                return self._json(400, {"error": "invalid_grant"})
            _, request, subject = entry
            verifier = form.get("code_verifier", "")
            challenge = (
                base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
                .decode()
                .rstrip("=")
            )
            if challenge != request["code_challenge"] or form.get("redirect_uri") not in (
                None,
                request["redirect_uri"],
            ):
                return self._json(400, {"error": "invalid_grant"})
            now = int(time.time())
            claims = {
                "iss": issuer,
                "aud": request["client_id"],
                "sub": subject,
                "nonce": request["nonce"],
                "iat": now,
                "exp": now + 300,
                "name": by_subject[subject].display_name,
            }
            token = jwt.encode(claims, key, algorithm="RS256", headers={"kid": kid})
            return self._json(200, {"id_token": token, "token_type": "Bearer", "expires_in": 300})

    server = ThreadingHTTPServer((host, port), Handler)
    thread = threading.Thread(target=server.serve_forever, name="dev-idp", daemon=True)
    thread.start()
    return DevIdentityProvider(server, issuer, thread)
