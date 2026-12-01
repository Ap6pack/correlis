from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

from correlis_store.config import env_or_file


@dataclass(frozen=True, slots=True)
class Settings:
    host: str = "0.0.0.0"
    port: int = 8080
    log_level: str = "INFO"
    scenario_dir: Path = Path("./scenarios")
    database_url: str | None = None
    alembic_config_path: Path = Path("./alembic.ini")
    credential_pepper: str | None = field(default=None, repr=False)
    ingest_max_body_bytes: int = 2_097_152
    ingest_max_batch_size: int = 100
    query_default_page_size: int = 50
    query_max_page_size: int = 200
    stream_scan_batch_size: int = 100
    stream_poll_interval_seconds: float = 0.5
    stream_heartbeat_seconds: float = 15.0
    stream_auth_recheck_seconds: float = 30.0
    stream_max_connections: int = 32
    stream_max_connections_per_collector: int = 2
    operator_stream_poll_seconds: float = 2.0
    operator_stream_max_connections: int = 200
    operator_stream_max_connections_per_operator: int = 6
    rate_limit_enabled: bool = True
    operator_rate_limit_per_minute: int = 600
    operator_rate_limit_burst: int = 120
    collector_rate_limit_per_minute: int = 1200
    collector_rate_limit_burst: int = 240
    oidc_issuer: str | None = None
    oidc_client_id: str | None = None
    oidc_client_secret: str | None = field(default=None, repr=False)
    oidc_redirect_uri: str | None = None
    oidc_scopes: str = "openid"
    session_lifetime_minutes: int = 720
    session_cookie_secure: bool = True
    web_dir: Path | None = None
    evidence_dir: Path | None = None
    evidence_max_bytes: int = 10 * 1024 * 1024

    def __post_init__(self) -> None:
        try:
            port = int(self.port)
        except (TypeError, ValueError) as exc:
            raise ValueError("CORRELIS_PORT must be an integer from 1 through 65535") from exc
        if not 1 <= port <= 65535:
            raise ValueError("CORRELIS_PORT must be an integer from 1 through 65535")
        object.__setattr__(self, "port", port)
        try:
            ingest_max_body_bytes = int(self.ingest_max_body_bytes)
        except (TypeError, ValueError) as exc:
            raise ValueError("CORRELIS_INGEST_MAX_BODY_BYTES must be a positive integer") from exc
        if ingest_max_body_bytes < 1:
            raise ValueError("CORRELIS_INGEST_MAX_BODY_BYTES must be a positive integer")
        try:
            ingest_max_batch_size = int(self.ingest_max_batch_size)
        except (TypeError, ValueError) as exc:
            raise ValueError(
                "CORRELIS_INGEST_MAX_BATCH_SIZE must be an integer from 1 through 500"
            ) from exc
        if not 1 <= ingest_max_batch_size <= 500:
            raise ValueError("CORRELIS_INGEST_MAX_BATCH_SIZE must be an integer from 1 through 500")
        object.__setattr__(self, "ingest_max_body_bytes", ingest_max_body_bytes)
        object.__setattr__(self, "ingest_max_batch_size", ingest_max_batch_size)
        try:
            query_default_page_size = int(self.query_default_page_size)
            query_max_page_size = int(self.query_max_page_size)
        except (TypeError, ValueError) as exc:
            raise ValueError("query page sizes must be positive integers") from exc
        if query_default_page_size < 1 or query_max_page_size < 1:
            raise ValueError("query page sizes must be positive integers")
        if query_max_page_size > 500:
            raise ValueError("CORRELIS_QUERY_MAX_PAGE_SIZE must not exceed 500")
        if query_default_page_size > query_max_page_size:
            raise ValueError(
                "CORRELIS_QUERY_DEFAULT_PAGE_SIZE must not exceed CORRELIS_QUERY_MAX_PAGE_SIZE"
            )
        object.__setattr__(self, "query_default_page_size", query_default_page_size)
        object.__setattr__(self, "query_max_page_size", query_max_page_size)
        object.__setattr__(self, "scenario_dir", Path(self.scenario_dir))
        for name, minimum, maximum, label in (
            ("stream_scan_batch_size", 1, 500, "CORRELIS_STREAM_SCAN_BATCH_SIZE"),
            ("stream_max_connections", 1, 1000, "CORRELIS_STREAM_MAX_CONNECTIONS"),
            (
                "operator_stream_max_connections",
                1,
                10000,
                "CORRELIS_OPERATOR_STREAM_MAX_CONNECTIONS",
            ),
            (
                "operator_stream_max_connections_per_operator",
                1,
                100,
                "CORRELIS_OPERATOR_STREAM_MAX_CONNECTIONS_PER_OPERATOR",
            ),
        ):
            try:
                value = int(getattr(self, name))
            except (TypeError, ValueError) as exc:
                raise ValueError(f"{label} is invalid") from exc
            if not minimum <= value <= maximum:
                raise ValueError(f"{label} is invalid")
            object.__setattr__(self, name, value)
        try:
            per_collector = int(self.stream_max_connections_per_collector)
        except (TypeError, ValueError) as exc:
            raise ValueError("CORRELIS_STREAM_MAX_CONNECTIONS_PER_COLLECTOR is invalid") from exc
        if per_collector < 1 or per_collector > self.stream_max_connections:
            raise ValueError("CORRELIS_STREAM_MAX_CONNECTIONS_PER_COLLECTOR is invalid")
        object.__setattr__(self, "stream_max_connections_per_collector", per_collector)
        if self.operator_stream_max_connections_per_operator > self.operator_stream_max_connections:
            raise ValueError("CORRELIS_OPERATOR_STREAM_MAX_CONNECTIONS_PER_OPERATOR is invalid")
        for name, minimum, maximum, label in (
            ("stream_poll_interval_seconds", 0.05, 60.0, "CORRELIS_STREAM_POLL_INTERVAL_SECONDS"),
            ("stream_heartbeat_seconds", 5.0, 300.0, "CORRELIS_STREAM_HEARTBEAT_SECONDS"),
            ("stream_auth_recheck_seconds", 5.0, 3600.0, "CORRELIS_STREAM_AUTH_RECHECK_SECONDS"),
            ("operator_stream_poll_seconds", 0.25, 60.0, "CORRELIS_OPERATOR_STREAM_POLL_SECONDS"),
        ):
            try:
                value = float(getattr(self, name))
            except (TypeError, ValueError) as exc:
                raise ValueError(f"{label} is invalid") from exc
            if not minimum <= value <= maximum:
                raise ValueError(f"{label} is invalid")
            object.__setattr__(self, name, value)
        object.__setattr__(self, "alembic_config_path", Path(self.alembic_config_path))
        object.__setattr__(self, "rate_limit_enabled", _parse_bool(self.rate_limit_enabled))
        object.__setattr__(
            self,
            "session_cookie_secure",
            _parse_bool(self.session_cookie_secure, "CORRELIS_SESSION_COOKIE_SECURE"),
        )
        try:
            lifetime = int(self.session_lifetime_minutes)
        except (TypeError, ValueError) as exc:
            raise ValueError("CORRELIS_SESSION_LIFETIME_MINUTES is invalid") from exc
        if not 5 <= lifetime <= 43_200:
            raise ValueError("CORRELIS_SESSION_LIFETIME_MINUTES must be from 5 through 43200")
        object.__setattr__(self, "session_lifetime_minutes", lifetime)
        try:
            evidence_max = int(self.evidence_max_bytes)
        except (TypeError, ValueError) as exc:
            raise ValueError("CORRELIS_EVIDENCE_MAX_BYTES is invalid") from exc
        if not 1 <= evidence_max <= 1024 * 1024 * 1024:
            raise ValueError("CORRELIS_EVIDENCE_MAX_BYTES must be from 1 through 1073741824")
        object.__setattr__(self, "evidence_max_bytes", evidence_max)
        if self.evidence_dir is not None:
            object.__setattr__(self, "evidence_dir", Path(self.evidence_dir))
        oidc = {
            "CORRELIS_OIDC_ISSUER": self.oidc_issuer,
            "CORRELIS_OIDC_CLIENT_ID": self.oidc_client_id,
            "CORRELIS_OIDC_REDIRECT_URI": self.oidc_redirect_uri,
        }
        if any(oidc.values()) and not all(oidc.values()):
            missing = sorted(name for name, value in oidc.items() if not value)
            raise ValueError(f"OIDC sign-in also requires {', '.join(missing)}")
        if self.oidc_issuer:
            _require_secure_url(self.oidc_issuer, "CORRELIS_OIDC_ISSUER")
            _require_secure_url(self.oidc_redirect_uri, "CORRELIS_OIDC_REDIRECT_URI")
            if "openid" not in str(self.oidc_scopes).split():
                raise ValueError("CORRELIS_OIDC_SCOPES must include openid")
        for name, label in (
            ("operator_rate_limit_per_minute", "CORRELIS_OPERATOR_RATE_LIMIT_PER_MINUTE"),
            ("operator_rate_limit_burst", "CORRELIS_OPERATOR_RATE_LIMIT_BURST"),
            ("collector_rate_limit_per_minute", "CORRELIS_COLLECTOR_RATE_LIMIT_PER_MINUTE"),
            ("collector_rate_limit_burst", "CORRELIS_COLLECTOR_RATE_LIMIT_BURST"),
        ):
            try:
                value = int(getattr(self, name))
            except (TypeError, ValueError) as exc:
                raise ValueError(f"{label} must be an integer from 1 through 1000000") from exc
            if not 1 <= value <= 1_000_000:
                raise ValueError(f"{label} must be an integer from 1 through 1000000")
            object.__setattr__(self, name, value)

    @classmethod
    def from_env(cls) -> Settings:
        return cls(
            host=os.getenv("CORRELIS_HOST", "0.0.0.0"),
            port=os.getenv("CORRELIS_PORT", "8080"),
            log_level=os.getenv("CORRELIS_LOG_LEVEL", "INFO"),
            scenario_dir=Path(os.getenv("CORRELIS_SCENARIO_DIR", "./scenarios")),
            database_url=env_or_file("CORRELIS_DATABASE_URL"),
            alembic_config_path=Path(os.getenv("CORRELIS_ALEMBIC_CONFIG", "./alembic.ini")),
            credential_pepper=env_or_file("CORRELIS_CREDENTIAL_PEPPER"),
            ingest_max_body_bytes=os.getenv("CORRELIS_INGEST_MAX_BODY_BYTES", "2097152"),
            ingest_max_batch_size=os.getenv("CORRELIS_INGEST_MAX_BATCH_SIZE", "100"),
            query_default_page_size=os.getenv("CORRELIS_QUERY_DEFAULT_PAGE_SIZE", "50"),
            query_max_page_size=os.getenv("CORRELIS_QUERY_MAX_PAGE_SIZE", "200"),
            stream_scan_batch_size=os.getenv("CORRELIS_STREAM_SCAN_BATCH_SIZE", "100"),
            stream_poll_interval_seconds=os.getenv("CORRELIS_STREAM_POLL_INTERVAL_SECONDS", "0.5"),
            stream_heartbeat_seconds=os.getenv("CORRELIS_STREAM_HEARTBEAT_SECONDS", "15.0"),
            stream_auth_recheck_seconds=os.getenv("CORRELIS_STREAM_AUTH_RECHECK_SECONDS", "30.0"),
            stream_max_connections=os.getenv("CORRELIS_STREAM_MAX_CONNECTIONS", "32"),
            stream_max_connections_per_collector=os.getenv(
                "CORRELIS_STREAM_MAX_CONNECTIONS_PER_COLLECTOR", "2"
            ),
            operator_stream_poll_seconds=os.getenv("CORRELIS_OPERATOR_STREAM_POLL_SECONDS", "2.0"),
            operator_stream_max_connections=os.getenv(
                "CORRELIS_OPERATOR_STREAM_MAX_CONNECTIONS", "200"
            ),
            operator_stream_max_connections_per_operator=os.getenv(
                "CORRELIS_OPERATOR_STREAM_MAX_CONNECTIONS_PER_OPERATOR", "6"
            ),
            rate_limit_enabled=os.getenv("CORRELIS_RATE_LIMIT_ENABLED", "true"),
            operator_rate_limit_per_minute=os.getenv(
                "CORRELIS_OPERATOR_RATE_LIMIT_PER_MINUTE", "600"
            ),
            operator_rate_limit_burst=os.getenv("CORRELIS_OPERATOR_RATE_LIMIT_BURST", "120"),
            collector_rate_limit_per_minute=os.getenv(
                "CORRELIS_COLLECTOR_RATE_LIMIT_PER_MINUTE", "1200"
            ),
            collector_rate_limit_burst=os.getenv("CORRELIS_COLLECTOR_RATE_LIMIT_BURST", "240"),
            oidc_issuer=os.getenv("CORRELIS_OIDC_ISSUER") or None,
            oidc_client_id=os.getenv("CORRELIS_OIDC_CLIENT_ID") or None,
            oidc_client_secret=env_or_file("CORRELIS_OIDC_CLIENT_SECRET"),
            oidc_redirect_uri=os.getenv("CORRELIS_OIDC_REDIRECT_URI") or None,
            oidc_scopes=os.getenv("CORRELIS_OIDC_SCOPES", "openid"),
            session_lifetime_minutes=os.getenv("CORRELIS_SESSION_LIFETIME_MINUTES", "720"),
            session_cookie_secure=os.getenv("CORRELIS_SESSION_COOKIE_SECURE", "true"),
            web_dir=Path(os.getenv("CORRELIS_WEB_DIR", "./web/dist")),
            evidence_dir=os.getenv("CORRELIS_EVIDENCE_DIR") or None,
            evidence_max_bytes=os.getenv("CORRELIS_EVIDENCE_MAX_BYTES", str(10 * 1024 * 1024)),
        )

    @property
    def oidc_enabled(self) -> bool:
        return bool(self.oidc_issuer and self.oidc_client_id and self.oidc_redirect_uri)


_TRUE = {"1", "true", "yes", "on"}
_FALSE = {"0", "false", "no", "off"}


def _parse_bool(value: object, label: str = "CORRELIS_RATE_LIMIT_ENABLED") -> bool:
    if isinstance(value, bool):
        return value
    text = str(value).strip().lower()
    if text in _TRUE:
        return True
    if text in _FALSE:
        return False
    raise ValueError(f"{label} must be true or false")


_LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1"}


def _require_secure_url(value: str | None, label: str) -> None:
    """Require https, allowing plain http only for loopback development hosts."""

    parsed = urlparse(str(value or ""))
    if not parsed.netloc:
        raise ValueError(f"{label} must be an absolute URL")
    if parsed.scheme == "https":
        return
    if parsed.scheme == "http" and parsed.hostname in _LOOPBACK_HOSTS:
        return
    raise ValueError(f"{label} must use https (http is allowed only for loopback hosts)")
