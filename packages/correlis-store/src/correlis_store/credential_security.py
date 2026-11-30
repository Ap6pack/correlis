from __future__ import annotations

import hashlib
import hmac
import secrets
import uuid
from dataclasses import dataclass, field

TOKEN_PREFIX = "correlis_v1"
TOKEN_VERSION = "v1"
DOMAIN = b"correlis-collector-credential-v1"
OPERATOR_TOKEN_PREFIX = "correlis_op_v1"
OPERATOR_DOMAIN = b"correlis-operator-credential-v1"
MIN_PEPPER_BYTES = 32
SECRET_RANDOM_BYTES = 32


class CredentialPepperConfigurationError(ValueError):
    pass


class TokenParseError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class ParsedCollectorToken:
    credential_id: str
    secret: str = field(repr=False)
    token_version: str = TOKEN_VERSION


def validate_credential_pepper(pepper: str | None) -> bytes:
    if not pepper:
        raise CredentialPepperConfigurationError("credential pepper is not configured")
    encoded = pepper.encode("utf-8")
    if len(encoded) < MIN_PEPPER_BYTES:
        raise CredentialPepperConfigurationError("credential pepper is too weak")
    return encoded


def generate_collector_token() -> tuple[str, str, str]:
    credential_id = str(uuid.uuid4())
    secret = secrets.token_urlsafe(SECRET_RANDOM_BYTES)
    return credential_id, secret, f"{TOKEN_PREFIX}.{credential_id}.{secret}"


def generate_operator_token() -> tuple[str, str, str]:
    credential_id = str(uuid.uuid4())
    secret = secrets.token_urlsafe(SECRET_RANDOM_BYTES)
    return credential_id, secret, f"{OPERATOR_TOKEN_PREFIX}.{credential_id}.{secret}"


def _parse_token(token: str, expected_prefix: str, kind: str) -> ParsedCollectorToken:
    try:
        prefix, credential_id, secret = token.split(".")
    except ValueError as exc:
        raise TokenParseError(f"malformed {kind} token") from exc
    if prefix != expected_prefix or not secret:
        raise TokenParseError(f"malformed {kind} token")
    try:
        parsed_uuid = uuid.UUID(credential_id)
    except ValueError as exc:
        raise TokenParseError(f"malformed {kind} token") from exc
    if str(parsed_uuid) != credential_id:
        raise TokenParseError(f"malformed {kind} token")
    return ParsedCollectorToken(credential_id=credential_id, secret=secret)


def parse_collector_token(token: str) -> ParsedCollectorToken:
    return _parse_token(token, TOKEN_PREFIX, "collector")


def parse_operator_token(token: str) -> ParsedCollectorToken:
    return _parse_token(token, OPERATOR_TOKEN_PREFIX, "operator")


def _digest(domain: bytes, pepper: str, credential_id: str, secret: str, token_version: str) -> str:
    key = validate_credential_pepper(pepper)
    msg = b"\x00".join([domain, token_version.encode(), credential_id.encode(), secret.encode()])
    return hmac.new(key, msg, hashlib.sha256).hexdigest()


def credential_digest(
    *, pepper: str, credential_id: str, secret: str, token_version: str = TOKEN_VERSION
) -> str:
    return _digest(DOMAIN, pepper, credential_id, secret, token_version)


def operator_credential_digest(
    *, pepper: str, credential_id: str, secret: str, token_version: str = TOKEN_VERSION
) -> str:
    return _digest(OPERATOR_DOMAIN, pepper, credential_id, secret, token_version)


def verify_credential_digest(
    *,
    pepper: str,
    credential_id: str,
    secret: str,
    expected_digest: str,
    token_version: str = TOKEN_VERSION,
) -> bool:
    actual = credential_digest(
        pepper=pepper, credential_id=credential_id, secret=secret, token_version=token_version
    )
    return hmac.compare_digest(actual, expected_digest)


def verify_operator_credential_digest(
    *,
    pepper: str,
    credential_id: str,
    secret: str,
    expected_digest: str,
    token_version: str = TOKEN_VERSION,
) -> bool:
    actual = operator_credential_digest(
        pepper=pepper, credential_id=credential_id, secret=secret, token_version=token_version
    )
    return hmac.compare_digest(actual, expected_digest)


SESSION_TOKEN_PREFIX = "correlis_sess_v1"
SESSION_DOMAIN = b"correlis-operator-session-v1"
CSRF_DOMAIN = b"correlis-operator-csrf-v1"


def generate_session_token() -> tuple[str, str, str]:
    session_id = str(uuid.uuid4())
    secret = secrets.token_urlsafe(SECRET_RANDOM_BYTES)
    return session_id, secret, f"{SESSION_TOKEN_PREFIX}.{session_id}.{secret}"


def parse_session_token(token: str) -> ParsedCollectorToken:
    return _parse_token(token, SESSION_TOKEN_PREFIX, "session")


def session_digest(
    *, pepper: str, session_id: str, secret: str, token_version: str = TOKEN_VERSION
) -> str:
    return _digest(SESSION_DOMAIN, pepper, session_id, secret, token_version)


def verify_session_digest(
    *,
    pepper: str,
    session_id: str,
    secret: str,
    expected_digest: str,
    token_version: str = TOKEN_VERSION,
) -> bool:
    actual = session_digest(
        pepper=pepper, session_id=session_id, secret=secret, token_version=token_version
    )
    return hmac.compare_digest(actual, expected_digest)


def session_csrf_token(*, pepper: str, session_id: str) -> str:
    """Per-session CSRF token; unforgeable without the server pepper."""

    key = validate_credential_pepper(pepper)
    return hmac.new(key, CSRF_DOMAIN + b"\x00" + session_id.encode(), hashlib.sha256).hexdigest()


def verify_session_csrf_token(*, pepper: str, session_id: str, presented: str | None) -> bool:
    if not presented:
        return False
    return hmac.compare_digest(session_csrf_token(pepper=pepper, session_id=session_id), presented)
