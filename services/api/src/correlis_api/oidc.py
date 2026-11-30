"""OpenID Connect authorization-code flow with PKCE for operator browser sign-in.

The client discovers provider metadata, builds authorization requests with
``state``, ``nonce``, and an S256 PKCE challenge, exchanges the code at the token
endpoint, and validates the ID token: an asymmetric signature from the provider's
JWKS, the exact issuer, the client ID audience (and ``azp`` when several
audiences are present), expiry, issue time, and the nonce. HTTP goes through an
injectable ``fetch`` callable.
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

import jwt
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

ALLOWED_ALGORITHMS = frozenset(
    {"RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA"}
)
CLOCK_LEEWAY_SECONDS = 60
LOGIN_STATE_TTL_SECONDS = 600

Fetch = Callable[[str, str, dict[str, str], bytes | None], tuple[int, bytes]]


class OidcError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


def urllib_fetch(method: str, url: str, headers: dict[str, str], body: bytes | None):
    request = Request(url, data=body, method=method, headers=headers)
    try:
        with urlopen(request, timeout=10) as response:
            return response.status, response.read()
    except HTTPError as exc:
        return exc.code, exc.read()
    except (URLError, OSError) as exc:
        raise OidcError(
            "oidc_provider_unreachable", f"OIDC provider is unreachable: {exc}"
        ) from exc


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def new_pkce_pair() -> tuple[str, str]:
    verifier = _b64url(secrets.token_bytes(48))
    challenge = _b64url(hashlib.sha256(verifier.encode()).digest())
    return verifier, challenge


@dataclass(frozen=True, slots=True)
class ProviderMetadata:
    issuer: str
    authorization_endpoint: str
    token_endpoint: str
    jwks_uri: str


class OidcClient:
    def __init__(
        self,
        *,
        issuer: str,
        client_id: str,
        redirect_uri: str,
        client_secret: str | None = None,
        scopes: str = "openid",
        fetch: Fetch = urllib_fetch,
        clock: Callable[[], float] = time.time,
        metadata_ttl_seconds: float = 3600,
    ):
        self.issuer = issuer
        self.client_id = client_id
        self.client_secret = client_secret
        self.redirect_uri = redirect_uri
        self.scopes = scopes
        self.fetch = fetch
        self.clock = clock
        self.metadata_ttl_seconds = metadata_ttl_seconds
        self._lock = threading.Lock()
        self._metadata: ProviderMetadata | None = None
        self._metadata_fetched_at = 0.0
        self._jwks: jwt.PyJWKSet | None = None

    def _get_json(self, url: str) -> dict[str, Any]:
        status, body = self.fetch("GET", url, {"Accept": "application/json"}, None)
        if status != 200:
            raise OidcError("oidc_provider_error", f"GET {url} returned {status}")
        try:
            data = json.loads(body)
        except ValueError as exc:
            raise OidcError("oidc_provider_error", f"GET {url} returned invalid JSON") from exc
        if not isinstance(data, dict):
            raise OidcError("oidc_provider_error", f"GET {url} returned a non-object")
        return data

    def metadata(self) -> ProviderMetadata:
        with self._lock:
            fresh = self.clock() - self._metadata_fetched_at < self.metadata_ttl_seconds
            if self._metadata is not None and fresh:
                return self._metadata
        url = self.issuer.rstrip("/") + "/.well-known/openid-configuration"
        data = self._get_json(url)
        if data.get("issuer") != self.issuer:
            raise OidcError("oidc_provider_error", "discovery issuer does not match configuration")
        try:
            metadata = ProviderMetadata(
                issuer=data["issuer"],
                authorization_endpoint=data["authorization_endpoint"],
                token_endpoint=data["token_endpoint"],
                jwks_uri=data["jwks_uri"],
            )
        except KeyError as exc:
            raise OidcError("oidc_provider_error", f"discovery is missing {exc}") from exc
        with self._lock:
            self._metadata = metadata
            self._metadata_fetched_at = self.clock()
        return metadata

    def authorization_url(self, *, state: str, nonce: str, code_challenge: str) -> str:
        query = urlencode(
            {
                "response_type": "code",
                "client_id": self.client_id,
                "redirect_uri": self.redirect_uri,
                "scope": self.scopes,
                "state": state,
                "nonce": nonce,
                "code_challenge": code_challenge,
                "code_challenge_method": "S256",
            }
        )
        endpoint = self.metadata().authorization_endpoint
        return f"{endpoint}{'&' if '?' in endpoint else '?'}{query}"

    def exchange_code(self, *, code: str, code_verifier: str) -> dict[str, Any]:
        form = {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": self.redirect_uri,
            "code_verifier": code_verifier,
        }
        headers = {
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/json",
        }
        if self.client_secret:
            credentials = f"{self.client_id}:{self.client_secret}".encode()
            headers["Authorization"] = "Basic " + base64.b64encode(credentials).decode()
        else:
            form["client_id"] = self.client_id
        status, body = self.fetch(
            "POST", self.metadata().token_endpoint, headers, urlencode(form).encode()
        )
        if status != 200:
            raise OidcError("oidc_token_exchange_failed", f"token endpoint returned {status}")
        try:
            data = json.loads(body)
        except ValueError as exc:
            raise OidcError("oidc_token_exchange_failed", "token response is not JSON") from exc
        if not isinstance(data, dict) or not isinstance(data.get("id_token"), str):
            raise OidcError("oidc_token_exchange_failed", "token response has no id_token")
        return data

    def _signing_key(self, kid: str | None, *, refresh: bool) -> jwt.PyJWK:
        with self._lock:
            jwks = None if refresh else self._jwks
        if jwks is None:
            jwks = jwt.PyJWKSet.from_dict(self._get_json(self.metadata().jwks_uri))
            with self._lock:
                self._jwks = jwks
        candidates = [k for k in jwks.keys if kid is None or k.key_id == kid]
        if len(candidates) != 1:
            raise KeyError(kid)
        return candidates[0]

    def verify_id_token(self, id_token: str, *, nonce: str) -> dict[str, Any]:
        try:
            header = jwt.get_unverified_header(id_token)
        except jwt.PyJWTError as exc:
            raise OidcError("oidc_token_invalid", "ID token is malformed") from exc
        algorithm = header.get("alg")
        if algorithm not in ALLOWED_ALGORITHMS:
            raise OidcError(
                "oidc_token_invalid", f"ID token algorithm {algorithm!r} is not allowed"
            )
        try:
            key = self._signing_key(header.get("kid"), refresh=False)
        except (KeyError, jwt.PyJWKSetError):
            try:
                key = self._signing_key(header.get("kid"), refresh=True)
            except (KeyError, jwt.PyJWKSetError) as exc:
                raise OidcError("oidc_token_invalid", "ID token signing key not found") from exc
        try:
            claims = jwt.decode(
                id_token,
                key=key,
                algorithms=[algorithm],
                audience=self.client_id,
                issuer=self.issuer,
                leeway=CLOCK_LEEWAY_SECONDS,
                options={"require": ["exp", "iat", "iss", "aud", "sub"]},
            )
        except jwt.PyJWTError as exc:
            raise OidcError("oidc_token_invalid", f"ID token is invalid: {exc}") from exc
        audiences = claims["aud"] if isinstance(claims["aud"], list) else [claims["aud"]]
        if len(audiences) > 1 and claims.get("azp") != self.client_id:
            raise OidcError("oidc_token_invalid", "ID token azp does not match the client")
        if not secrets.compare_digest(str(claims.get("nonce", "")), nonce):
            raise OidcError("oidc_token_invalid", "ID token nonce does not match")
        if not isinstance(claims.get("sub"), str) or not claims["sub"]:
            raise OidcError("oidc_token_invalid", "ID token subject is missing")
        return claims


class LoginStateCodec:
    """Encrypts the pending login (state, nonce, PKCE verifier, return path) into a cookie."""

    DOMAIN = b"correlis-oidc-login-state-v1"

    def __init__(self, pepper: str, *, clock: Callable[[], float] = time.time):
        self._key = HKDF(algorithm=SHA256(), length=32, salt=None, info=self.DOMAIN).derive(
            pepper.encode()
        )
        self._clock = clock

    def encode(self, *, state: str, nonce: str, verifier: str, next_path: str) -> str:
        payload = json.dumps(
            {
                "state": state,
                "nonce": nonce,
                "verifier": verifier,
                "next": next_path,
                "exp": int(self._clock()) + LOGIN_STATE_TTL_SECONDS,
            },
            separators=(",", ":"),
        ).encode()
        iv = secrets.token_bytes(12)
        return _b64url(iv + AESGCM(self._key).encrypt(iv, payload, self.DOMAIN))

    def decode(self, value: str | None) -> dict[str, Any]:
        if not value:
            raise OidcError("oidc_state_invalid", "sign-in state is missing")
        try:
            raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
            payload = json.loads(AESGCM(self._key).decrypt(raw[:12], raw[12:], self.DOMAIN))
        except Exception as exc:
            raise OidcError("oidc_state_invalid", "sign-in state is invalid") from exc
        if int(payload.get("exp", 0)) < self._clock():
            raise OidcError("oidc_state_invalid", "sign-in state has expired")
        return payload


def safe_next_path(value: str | None, default: str = "/") -> str:
    """Accept only same-origin absolute paths to prevent open redirects."""

    if not value or not value.startswith("/") or value.startswith("//") or "\\" in value:
        return default
    if any(ord(c) < 0x20 for c in value):
        return default
    return value
