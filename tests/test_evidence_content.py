from __future__ import annotations

import hashlib
import os
from datetime import UTC, datetime
from pathlib import Path

import pytest
from correlis_api.app import create_app
from correlis_api.settings import Settings
from correlis_schema import EntityRef, EntityType, EvidenceRef, EvidenceType, Observation
from correlis_store import (
    CollectorRepository,
    EvidenceContentError,
    EvidenceContentRepository,
    EvidenceContentStore,
    EvidenceHashMismatch,
    EvidenceIntegrityError,
    EvidenceTooLarge,
    OperatorRepository,
    OperatorRole,
    normalize_media_type,
    normalize_sha256,
)
from correlis_store.models import Base
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

PEPPER = "non-production-test-pepper-value-32-bytes"
ROOT = Path(__file__).parents[1]
CONTENT = b'{"alert":"ET EXPLOIT attempt","src":"203.0.113.44"}\n'
SHA = hashlib.sha256(CONTENT).hexdigest()


def test_store_writes_atomically_and_verifies(tmp_path):
    store = EvidenceContentStore(tmp_path)
    writer = store.writer("tenant-a", SHA, max_bytes=1024)
    writer.write(CONTENT[:10])
    writer.write(CONTENT[10:])
    assert writer.finish() is True
    assert store.read_verified("tenant-a", SHA.upper()) == CONTENT
    again = store.writer("tenant-a", SHA, max_bytes=1024)
    again.write(CONTENT)
    assert again.finish() is False
    assert not store.exists("tenant-b", SHA), "content is tenant-scoped"

    wrong = store.writer("tenant-a", "0" * 64, max_bytes=1024)
    wrong.write(CONTENT)
    with pytest.raises(EvidenceHashMismatch):
        wrong.finish()
    assert not store.exists("tenant-a", "0" * 64)

    big = store.writer("tenant-a", "1" * 64, max_bytes=8)
    with pytest.raises(EvidenceTooLarge):
        big.write(b"x" * 9)
    leftovers = [p.name for p in tmp_path.rglob("*") if p.name.startswith(".upload-")]
    assert leftovers == []

    path = store.path_for("tenant-a", SHA)
    os.chmod(path, 0o640)
    path.write_bytes(b"tampered")
    with pytest.raises(EvidenceIntegrityError):
        store.read_verified("tenant-a", SHA)


def test_paths_never_contain_tenant_ids(tmp_path):
    store = EvidenceContentStore(tmp_path)
    path = store.path_for("../../etc", SHA)
    assert path.resolve().is_relative_to(tmp_path.resolve())
    assert ".." not in path.relative_to(tmp_path).parts
    with pytest.raises(EvidenceContentError):
        store.path_for("tenant-a", "../" + "a" * 61)
    assert normalize_sha256(SHA.upper()) == SHA
    assert normalize_media_type("Application/JSON; charset=utf-8") == "application/json"
    assert normalize_media_type("text/html<script>") == "application/octet-stream"
    assert normalize_media_type(None) == "application/octet-stream"


def _observation(evidence_sha: str) -> Observation:
    return Observation(
        id="obs-1",
        tenant_id="tenant-a",
        event_time=datetime(2026, 1, 1, 12, tzinfo=UTC),
        source="suricata",
        sensor_id="ids-1",
        event_class="network_activity",
        activity="alert",
        subject=EntityRef(id="ip:203.0.113.44", type=EntityType.IP_ADDRESS, label="attacker"),
        evidence=[
            EvidenceRef(
                id="ev-alert-1",
                type=EvidenceType.RAW_EVENT,
                source="suricata",
                locator="eve.json#1",
                sha256=evidence_sha,
                collected_at=datetime(2026, 1, 1, tzinfo=UTC),
            )
        ],
    )


@pytest.fixture
def make_env(tmp_path):
    clients = []

    def build(**overrides):
        engine = create_engine(f"sqlite:///{tmp_path / f'ev{len(clients)}.sqlite'}", future=True)
        Base.metadata.create_all(engine)
        sf = sessionmaker(bind=engine, class_=Session, expire_on_commit=False, future=True)
        collectors = CollectorRepository(sf)
        tokens = {}
        for tenant in ("tenant-a", "tenant-b"):
            collectors.create_collector(
                tenant_id=tenant, collector_id="ids", name="IDS", source="suricata"
            )
            tokens[tenant] = collectors.issue_credential(
                tenant, "ids", name="t", pepper=PEPPER
            ).token
        operators = OperatorRepository(sf)
        operators.create_operator(operator_id="ada", display_name="Ada")
        operators.grant_tenant_role("ada", "tenant-a", OperatorRole.VIEWER, granted_by="t")
        tokens["operator"] = operators.issue_credential("ada", name="t", pepper=PEPPER).token
        values = {
            "scenario_dir": ROOT / "scenarios",
            "alembic_config_path": ROOT / "alembic.ini",
            "credential_pepper": PEPPER,
            "evidence_dir": tmp_path / f"evidence{len(clients)}",
            "evidence_max_bytes": 1024,
        }
        values.update(overrides)
        client = TestClient(create_app(Settings(**values), engine=engine))
        client.__enter__()
        clients.append(client)
        return client, sf, tokens, values

    yield build
    for client in clients:
        client.__exit__(None, None, None)


def _auth(token, **extra):
    return {"Authorization": f"Bearer {token}", **extra}


def _ingest(client, token, sha):
    response = client.post(
        "/api/v1/observations",
        content=_observation(sha).model_dump_json(),
        headers=_auth(token, **{"Content-Type": "application/json"}),
    )
    assert response.status_code == 201, response.text


def test_upload_read_and_download(make_env):
    client, sf, tokens, values = make_env()
    _ingest(client, tokens["tenant-a"], SHA)
    meta_url = "/api/v1/tenants/tenant-a/evidence/ev-alert-1"
    before = client.get(meta_url, headers=_auth(tokens["operator"])).json()
    assert before["content"] == {
        "available": False,
        "size_bytes": None,
        "media_type": None,
        "stored_at": None,
    }
    assert client.get(meta_url + "/content", headers=_auth(tokens["operator"])).status_code == 404

    upload = lambda sha, body, **h: client.put(  # noqa: E731
        f"/api/v1/evidence-content/{sha}",
        content=body,
        headers=_auth(tokens["tenant-a"], **h),
    )
    wrong = upload("0" * 64, CONTENT)
    assert wrong.status_code == 422
    assert wrong.json()["detail"]["code"] == "evidence_content_hash_mismatch"
    too_big = upload(hashlib.sha256(b"x" * 2048).hexdigest(), b"x" * 2048)
    assert too_big.status_code == 413
    created = upload(SHA.upper(), CONTENT, **{"Content-Type": "application/json"})
    assert created.status_code == 201
    assert created.json() | {"request_id": None} == {
        "request_id": None,
        "sha256": SHA,
        "size_bytes": len(CONTENT),
        "media_type": "application/json",
        "disposition": "created",
    }
    repeat = upload(SHA, CONTENT)
    assert repeat.status_code == 200 and repeat.json()["disposition"] == "existing"

    meta = client.get(meta_url, headers=_auth(tokens["operator"])).json()
    assert meta["sha256"] == SHA and meta["locator"] == "eve.json#1"
    assert meta["content"]["available"] is True
    assert meta["content"]["size_bytes"] == len(CONTENT)

    download = client.get(meta_url + "/content", headers=_auth(tokens["operator"]))
    assert download.status_code == 200
    assert download.content == CONTENT
    assert download.headers["content-type"] == "application/octet-stream"
    assert download.headers["content-disposition"].startswith("attachment;")
    assert download.headers["x-content-type-options"] == "nosniff"
    assert download.headers["content-security-policy"] == "sandbox; default-src 'none'"
    assert download.headers["cache-control"] == "no-store"
    assert download.headers["x-correlis-evidence-sha256"] == SHA
    (access,) = EvidenceContentRepository(sf).list_access("tenant-a")
    assert (access.operator_id, access.evidence_id, access.sha256) == ("ada", "ev-alert-1", SHA)


def test_tenant_isolation_and_authorization(make_env):
    client, sf, tokens, _ = make_env()
    _ingest(client, tokens["tenant-a"], SHA)
    client.put(
        f"/api/v1/evidence-content/{SHA}", content=CONTENT, headers=_auth(tokens["tenant-b"])
    )
    meta = client.get(
        "/api/v1/tenants/tenant-a/evidence/ev-alert-1", headers=_auth(tokens["operator"])
    ).json()
    assert meta["content"]["available"] is False, "tenant-b's upload does not satisfy tenant-a"
    other = client.get(
        "/api/v1/tenants/tenant-b/evidence/ev-alert-1", headers=_auth(tokens["operator"])
    )
    assert other.status_code == 404
    as_collector = client.get(
        "/api/v1/tenants/tenant-a/evidence/ev-alert-1/content", headers=_auth(tokens["tenant-a"])
    )
    assert as_collector.status_code == 401
    unknown = client.get(
        "/api/v1/tenants/tenant-a/evidence/missing", headers=_auth(tokens["operator"])
    )
    assert unknown.status_code == 404
    unauthenticated = client.put(f"/api/v1/evidence-content/{SHA}", content=CONTENT)
    assert unauthenticated.status_code == 401


def test_tampered_content_is_never_served(make_env):
    client, _, tokens, values = make_env()
    _ingest(client, tokens["tenant-a"], SHA)
    client.put(
        f"/api/v1/evidence-content/{SHA}", content=CONTENT, headers=_auth(tokens["tenant-a"])
    )
    path = EvidenceContentStore(values["evidence_dir"]).path_for("tenant-a", SHA)
    os.chmod(path, 0o640)
    path.write_bytes(b"tampered evidence")
    response = client.get(
        "/api/v1/tenants/tenant-a/evidence/ev-alert-1/content", headers=_auth(tokens["operator"])
    )
    assert response.status_code == 500
    assert response.json()["detail"]["code"] == "evidence_content_integrity_failure"
    assert b"tampered" not in response.content


def test_storage_not_configured(make_env):
    client, _, tokens, _ = make_env(evidence_dir=None)
    response = client.put(
        f"/api/v1/evidence-content/{SHA}", content=CONTENT, headers=_auth(tokens["tenant-a"])
    )
    assert response.status_code == 503
    assert response.json()["detail"]["code"] == "evidence_storage_not_configured"


def test_evidence_settings_validation():
    with pytest.raises(ValueError, match="EVIDENCE_MAX_BYTES"):
        Settings(evidence_max_bytes=0)
    assert Settings().evidence_dir is None
