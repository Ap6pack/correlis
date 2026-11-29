from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from correlis_store import (
    CollectorRepository,
    InvalidOperatorCredentialExpiration,
    OperatorAlreadyExists,
    OperatorAuthenticator,
    OperatorAuthEventKind,
    OperatorAuthOutcome,
    OperatorAuthReasonCode,
    OperatorDisabled,
    OperatorNotFound,
    OperatorRepository,
    OperatorRole,
    OperatorStatus,
    OperatorTenantGrantNotFound,
    is_operator_principal_active,
)
from correlis_store.collector_auth import CollectorAuthenticator
from correlis_store.credential_security import (
    TokenParseError,
    credential_digest,
    generate_collector_token,
    generate_operator_token,
    operator_credential_digest,
    parse_collector_token,
    parse_operator_token,
    verify_operator_credential_digest,
)
from correlis_store.models import Base, OperatorAuthEventRecord, OperatorCredentialRecord
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

PEPPER = "non-production-test-pepper-value-32-bytes"
REQ = {"request_id": "rid-1", "request_method": "GET", "request_path": "/api/v1/operators/me"}


@pytest.fixture
def session():
    engine = create_engine("sqlite:///:memory:", future=True)
    Base.metadata.create_all(engine)
    with Session(engine, future=True, expire_on_commit=False) as s:
        yield s


@pytest.fixture
def repo(session):
    return OperatorRepository(session)


def _operator_with_token(repo, *, operator_id="op-1", tenant="tenant-a", role="viewer"):
    repo.create_operator(operator_id=operator_id, display_name="Ada Analyst")
    if tenant:
        repo.grant_tenant_role(operator_id, tenant, role, granted_by="admin-cli")
    return repo.issue_credential(operator_id, name="laptop", pepper=PEPPER)


def _events(session):
    return session.scalars(
        select(OperatorAuthEventRecord).order_by(OperatorAuthEventRecord.occurred_at)
    ).all()


def test_operator_tokens_are_distinct_from_collector_tokens():
    cid, secret, token = generate_operator_token()
    assert token.startswith("correlis_op_v1.")
    assert parse_operator_token(token).credential_id == cid
    with pytest.raises(TokenParseError):
        parse_collector_token(token)
    _, _, collector_token = generate_collector_token()
    with pytest.raises(TokenParseError):
        parse_operator_token(collector_token)
    operator_digest = operator_credential_digest(pepper=PEPPER, credential_id=cid, secret=secret)
    assert operator_digest != credential_digest(pepper=PEPPER, credential_id=cid, secret=secret)
    assert verify_operator_credential_digest(
        pepper=PEPPER, credential_id=cid, secret=secret, expected_digest=operator_digest
    )


def test_issue_and_authenticate_records_success_without_secrets(session, repo):
    issued = _operator_with_token(repo)
    assert issued.token not in repr(issued)
    decision = OperatorAuthenticator(session, PEPPER).authenticate(issued.token, **REQ)
    assert decision.authenticated
    assert decision.principal is not None
    assert decision.principal.operator_id == "op-1"
    assert decision.principal.display_name == "Ada Analyst"
    row = session.get(OperatorCredentialRecord, issued.credential.credential_id)
    assert row is not None and row.last_used_at is not None
    assert issued.token not in " ".join(str(v) for v in vars(row).values())
    assert repo.get_operator("op-1").last_authenticated_at is not None
    (event,) = _events(session)
    assert event.event_kind == OperatorAuthEventKind.AUTHENTICATION.value
    assert event.outcome == OperatorAuthOutcome.SUCCESS.value
    assert "correlis_op_v1" not in " ".join(str(v) for v in vars(event).values())


@pytest.mark.parametrize(
    ("token", "reason"),
    [
        (None, OperatorAuthReasonCode.CREDENTIALS_MISSING),
        ("", OperatorAuthReasonCode.CREDENTIALS_MISSING),
        ("not-a-token", OperatorAuthReasonCode.TOKEN_MALFORMED),
        (
            "correlis_op_v1.00000000-0000-0000-0000-000000000000.secret",
            OperatorAuthReasonCode.CREDENTIAL_NOT_FOUND,
        ),
    ],
)
def test_malformed_and_unknown_tokens_are_rejected(session, token, reason):
    decision = OperatorAuthenticator(session, PEPPER).authenticate(token, **REQ)
    assert not decision.authenticated and decision.principal is None
    assert decision.reason_code == reason
    (event,) = _events(session)
    assert event.outcome == OperatorAuthOutcome.REJECTED.value
    assert event.reason_code == reason.value


def test_collector_and_operator_tokens_are_not_interchangeable(session, repo):
    collectors = CollectorRepository(session)
    collectors.create_collector(
        tenant_id="tenant-a", collector_id="c-1", name="Outrider", source="outrider"
    )
    collector_token = collectors.issue_credential(
        "tenant-a", "c-1", name="primary", pepper=PEPPER
    ).token
    operator_token = _operator_with_token(repo).token
    as_operator = OperatorAuthenticator(session, PEPPER).authenticate(collector_token, **REQ)
    assert as_operator.reason_code == OperatorAuthReasonCode.TOKEN_MALFORMED
    as_collector = CollectorAuthenticator(session, PEPPER).authenticate(operator_token, **REQ)
    assert not as_collector.authenticated


def test_wrong_secret_revoked_expired_and_disabled_are_rejected(session, repo):
    issued = _operator_with_token(repo)
    auth = OperatorAuthenticator(session, PEPPER)
    prefix, cid, _secret = issued.token.split(".")
    wrong = auth.authenticate(f"{prefix}.{cid}.wrong-secret", **REQ)
    assert wrong.reason_code == OperatorAuthReasonCode.CREDENTIAL_SECRET_MISMATCH

    later = datetime.now(UTC) + timedelta(days=31)
    expired = OperatorAuthenticator(session, PEPPER, now=lambda: later).authenticate(
        issued.token, **REQ
    )
    assert expired.reason_code == OperatorAuthReasonCode.CREDENTIAL_EXPIRED

    repo.disable_operator("op-1")
    disabled = auth.authenticate(issued.token, **REQ)
    assert disabled.reason_code == OperatorAuthReasonCode.OPERATOR_DISABLED
    with pytest.raises(OperatorDisabled):
        repo.issue_credential("op-1", name="other", pepper=PEPPER)

    repo.enable_operator("op-1")
    assert auth.authenticate(issued.token, **REQ).authenticated
    repo.revoke_credential(issued.credential.credential_id)
    revoked = auth.authenticate(issued.token, **REQ)
    assert revoked.reason_code == OperatorAuthReasonCode.CREDENTIAL_REVOKED


def test_credentials_always_expire_within_limits(repo):
    fixed = datetime(2026, 11, 29, 12, tzinfo=UTC)
    fixed_repo = OperatorRepository(repo._session_or_factory, now=lambda: fixed)
    fixed_repo.create_operator(operator_id="op-1", display_name="Ada")
    default = fixed_repo.issue_credential("op-1", name="default", pepper=PEPPER)
    assert default.credential.expires_at == fixed + timedelta(days=30)
    explicit = fixed_repo.issue_credential(
        "op-1", name="max", pepper=PEPPER, expires_at=fixed + timedelta(days=90)
    )
    assert explicit.credential.expires_at == fixed + timedelta(days=90)
    naive = fixed_repo.issue_credential(
        "op-1", name="naive", pepper=PEPPER, expires_at=datetime(2026, 12, 1)
    )
    assert naive.credential.expires_at == datetime(2026, 12, 1, tzinfo=UTC)
    for bad in (fixed, fixed - timedelta(days=1), fixed + timedelta(days=90, seconds=1)):
        with pytest.raises(InvalidOperatorCredentialExpiration):
            fixed_repo.issue_credential("op-1", name="bad", pepper=PEPPER, expires_at=bad)
    assert sorted(c.name for c in fixed_repo.list_credentials("op-1")) == [
        "default",
        "max",
        "naive",
    ]


def test_tenant_authorization_requires_grant_and_role(session, repo):
    issued = _operator_with_token(repo, role="viewer")
    auth = OperatorAuthenticator(session, PEPPER)
    principal = auth.authenticate(issued.token, **REQ).principal
    assert principal is not None

    ok = auth.authorize_tenant(principal, "tenant-a", OperatorRole.VIEWER, **REQ)
    assert ok.authorized and ok.context is not None
    assert (ok.context.tenant_id, ok.context.role) == ("tenant-a", OperatorRole.VIEWER)
    assert ok.context.credential_id == issued.credential.credential_id

    insufficient = auth.authorize_tenant(principal, "tenant-a", OperatorRole.ANALYST, **REQ)
    assert not insufficient.authorized and insufficient.context is None
    assert insufficient.reason_code == OperatorAuthReasonCode.TENANT_ROLE_INSUFFICIENT

    other = auth.authorize_tenant(principal, "tenant-b", OperatorRole.VIEWER, **REQ)
    assert other.reason_code == OperatorAuthReasonCode.TENANT_GRANT_MISSING

    repo.grant_tenant_role("op-1", "tenant-a", OperatorRole.ADMIN, granted_by="admin-cli")
    upgraded = auth.authorize_tenant(principal, "tenant-a", OperatorRole.ANALYST, **REQ)
    assert upgraded.authorized and upgraded.context.role == OperatorRole.ADMIN

    repo.revoke_tenant_grant("op-1", "tenant-a")
    revoked = auth.authorize_tenant(principal, "tenant-a", OperatorRole.VIEWER, **REQ)
    assert revoked.reason_code == OperatorAuthReasonCode.TENANT_GRANT_MISSING

    authz = [e for e in _events(session) if e.event_kind == "authorization"]
    assert [(e.tenant_id, e.required_role, e.outcome) for e in authz] == [
        ("tenant-a", "viewer", "success"),
        ("tenant-a", "analyst", "rejected"),
        ("tenant-b", "viewer", "rejected"),
        ("tenant-a", "analyst", "success"),
        ("tenant-a", "viewer", "rejected"),
    ]
    listed = repo.list_auth_events(operator_id="op-1", tenant_id="tenant-b")
    assert [e.reason_code for e in listed] == [OperatorAuthReasonCode.TENANT_GRANT_MISSING]


def test_role_ordering():
    assert OperatorRole.ADMIN.satisfies(OperatorRole.ANALYST)
    assert OperatorRole.ANALYST.satisfies(OperatorRole.VIEWER)
    assert not OperatorRole.VIEWER.satisfies(OperatorRole.ANALYST)
    assert OperatorRole.VIEWER.satisfies(OperatorRole.VIEWER)


def test_grants_and_operator_administration(repo):
    repo.create_operator(operator_id="op-1", display_name="Ada")
    with pytest.raises(OperatorAlreadyExists):
        repo.create_operator(operator_id="op-1", display_name="Duplicate")
    with pytest.raises(OperatorNotFound):
        repo.grant_tenant_role("missing", "tenant-a", "viewer", granted_by="admin-cli")
    with pytest.raises(ValueError):
        repo.grant_tenant_role("op-1", "tenant-a", "superuser", granted_by="admin-cli")
    with pytest.raises(ValueError):
        repo.grant_tenant_role("op-1", " ", "viewer", granted_by="admin-cli")
    with pytest.raises(ValueError):
        repo.grant_tenant_role("op-1", "t" * 129, "viewer", granted_by="admin-cli")
    repo.grant_tenant_role("op-1", "tenant-b", "analyst", granted_by="admin-cli")
    repo.grant_tenant_role("op-1", "tenant-a", "viewer", granted_by="admin-cli")
    assert [(g.tenant_id, g.role) for g in repo.list_tenant_grants(operator_id="op-1")] == [
        ("tenant-a", OperatorRole.VIEWER),
        ("tenant-b", OperatorRole.ANALYST),
    ]
    with pytest.raises(OperatorTenantGrantNotFound):
        repo.revoke_tenant_grant("op-1", "tenant-c")
    assert repo.disable_operator("op-1").status == OperatorStatus.DISABLED
    assert repo.enable_operator("op-1").disabled_at is None
    assert [o.operator_id for o in repo.list_operators()] == ["op-1"]


def test_principal_activity_tracks_revocation_expiry_and_status(session, repo):
    issued = _operator_with_token(repo)
    principal = OperatorAuthenticator(session, PEPPER).authenticate(issued.token, **REQ).principal
    assert is_operator_principal_active(session, principal)
    assert not is_operator_principal_active(
        session, principal, now=datetime.now(UTC) + timedelta(days=31)
    )
    repo.disable_operator("op-1")
    assert not is_operator_principal_active(session, principal)
    repo.enable_operator("op-1")
    repo.revoke_credential(issued.credential.credential_id)
    assert not is_operator_principal_active(session, principal)


def test_operator_migration_upgrades_and_downgrades(tmp_path, monkeypatch):
    from alembic import command
    from alembic.config import Config
    from sqlalchemy import inspect

    db = tmp_path / "operators.sqlite"
    monkeypatch.setenv("CORRELIS_DATABASE_URL", f"sqlite:///{db}")
    config = Config("alembic.ini")
    tables = {"operators", "operator_tenant_grants", "operator_credentials", "operator_auth_events"}
    command.upgrade(config, "head")
    engine = create_engine(f"sqlite:///{db}", future=True)
    try:
        assert tables.issubset(set(inspect(engine).get_table_names()))
        credential_columns = {
            c["name"]: c for c in inspect(engine).get_columns("operator_credentials")
        }
        assert credential_columns["expires_at"]["nullable"] is False
        command.downgrade(config, "0011_attack_scene_config")
        assert tables.isdisjoint(set(inspect(engine).get_table_names()))
        assert "collectors" in set(inspect(engine).get_table_names())
    finally:
        engine.dispose()
