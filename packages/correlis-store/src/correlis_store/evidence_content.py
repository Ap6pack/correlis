"""Immutable, content-addressed storage for raw evidence bytes.

Evidence references (``EvidenceRef``) name content by SHA-256. This module
stores that content on a filesystem root, keyed by tenant and hash:

    <root>/<sha256(tenant_id)[:32]>/<sha256[:2]>/<sha256>

The tenant directory is a hash, so tenant identifiers never become path
components. Writes stream into a temporary file in the destination directory
while hashing, enforce a size limit, reject any hash mismatch, and publish with
an atomic rename; existing content is never overwritten. Reads re-verify the
hash before returning bytes. A database row per (tenant, sha256) records size,
media type, and uploader; access by operators is recorded separately.
"""

from __future__ import annotations

import hashlib
import os
import re
import tempfile
import uuid
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from .models import EvidenceContentAccessRecord, EvidenceContentRecord

SHA256_PATTERN = re.compile(r"^[a-f0-9]{64}$")
MEDIA_TYPE_PATTERN = re.compile(
    r"^[a-z0-9][a-z0-9!#$&^_.+-]{0,63}/[a-z0-9][a-z0-9!#$&^_.+-]{0,63}$"
)
DEFAULT_MEDIA_TYPE = "application/octet-stream"


class EvidenceContentError(Exception):
    code = "evidence_content_invalid"


class EvidenceTooLarge(EvidenceContentError):
    code = "evidence_content_too_large"


class EvidenceHashMismatch(EvidenceContentError):
    code = "evidence_content_hash_mismatch"


class EvidenceIntegrityError(EvidenceContentError):
    """Stored bytes no longer match their address; never served."""

    code = "evidence_content_integrity_failure"


def normalize_sha256(value: str) -> str:
    value = (value or "").strip().lower()
    if not SHA256_PATTERN.fullmatch(value):
        raise EvidenceContentError("sha256 must be 64 hexadecimal characters")
    return value


def normalize_media_type(value: str | None) -> str:
    media = (value or "").split(";", 1)[0].strip().lower()
    return media if MEDIA_TYPE_PATTERN.fullmatch(media) else DEFAULT_MEDIA_TYPE


class EvidenceWriter:
    """Streams one upload into a temporary file, hashing and bounding it."""

    def __init__(self, final_path: Path, expected_sha256: str, max_bytes: int):
        self._final = final_path
        self._expected = expected_sha256
        self._max = max_bytes
        self._hash = hashlib.sha256()
        self.size = 0
        final_path.parent.mkdir(parents=True, exist_ok=True)
        handle, name = tempfile.mkstemp(prefix=".upload-", dir=final_path.parent)
        self._file = os.fdopen(handle, "wb")
        self._temp = Path(name)
        self._closed = False

    def write(self, chunk: bytes) -> None:
        self.size += len(chunk)
        if self.size > self._max:
            self.abort()
            raise EvidenceTooLarge(f"evidence content exceeds {self._max} bytes")
        self._hash.update(chunk)
        self._file.write(chunk)

    def finish(self) -> bool:
        """Publish the content; return False if identical content already existed."""

        self._file.flush()
        os.fsync(self._file.fileno())
        self._file.close()
        self._closed = True
        actual = self._hash.hexdigest()
        if actual != self._expected:
            self._temp.unlink(missing_ok=True)
            raise EvidenceHashMismatch("uploaded bytes do not match the sha256 in the path")
        if self._final.exists():
            self._temp.unlink(missing_ok=True)
            return False
        os.chmod(self._temp, 0o440)
        os.replace(self._temp, self._final)
        return True

    def abort(self) -> None:
        if not self._closed:
            self._file.close()
            self._closed = True
        self._temp.unlink(missing_ok=True)


class EvidenceContentStore:
    def __init__(self, root: Path | str):
        self.root = Path(root)

    def path_for(self, tenant_id: str, sha256: str) -> Path:
        sha256 = normalize_sha256(sha256)
        tenant_dir = hashlib.sha256(tenant_id.encode("utf-8")).hexdigest()[:32]
        return self.root / tenant_dir / sha256[:2] / sha256

    def writer(self, tenant_id: str, sha256: str, *, max_bytes: int) -> EvidenceWriter:
        return EvidenceWriter(self.path_for(tenant_id, sha256), normalize_sha256(sha256), max_bytes)

    def exists(self, tenant_id: str, sha256: str) -> bool:
        return self.path_for(tenant_id, sha256).is_file()

    def read_verified(self, tenant_id: str, sha256: str) -> bytes:
        sha256 = normalize_sha256(sha256)
        data = self.path_for(tenant_id, sha256).read_bytes()
        if hashlib.sha256(data).hexdigest() != sha256:
            raise EvidenceIntegrityError(f"stored evidence {sha256} failed verification")
        return data


@dataclass(frozen=True, slots=True)
class EvidenceContent:
    tenant_id: str
    sha256: str
    size_bytes: int
    media_type: str
    collector_id: str | None
    stored_at: datetime


def _content(r: EvidenceContentRecord) -> EvidenceContent:
    return EvidenceContent(
        r.tenant_id, r.sha256, int(r.size_bytes), r.media_type, r.collector_id, r.stored_at
    )


class EvidenceContentRepository:
    def __init__(
        self,
        session_or_factory: Session | sessionmaker[Session] | Callable[[], Session],
        *,
        now: Callable[[], datetime] | None = None,
    ):
        self._session_or_factory = session_or_factory
        self._now = now or (lambda: datetime.now(UTC))

    @contextmanager
    def _scope(self) -> Iterator[Session]:
        if isinstance(self._session_or_factory, Session):
            yield self._session_or_factory
            return
        s = self._session_or_factory()
        try:
            yield s
        finally:
            s.close()

    def record_content(
        self,
        tenant_id: str,
        sha256: str,
        *,
        size_bytes: int,
        media_type: str,
        collector_id: str | None,
    ) -> tuple[EvidenceContent, bool]:
        """Record stored content once; return (content, created)."""

        sha256 = normalize_sha256(sha256)
        with self._scope() as s:
            existing = s.get(EvidenceContentRecord, {"tenant_id": tenant_id, "sha256": sha256})
            if existing is not None:
                return _content(existing), False
            record = EvidenceContentRecord(
                tenant_id=tenant_id,
                sha256=sha256,
                size_bytes=size_bytes,
                media_type=normalize_media_type(media_type),
                collector_id=collector_id,
                stored_at=self._now(),
            )
            s.add(record)
            try:
                s.commit()
            except IntegrityError:
                s.rollback()
                existing = s.get(EvidenceContentRecord, {"tenant_id": tenant_id, "sha256": sha256})
                if existing is None:
                    raise
                return _content(existing), False
            return _content(record), True

    def get_content(self, tenant_id: str, sha256: str) -> EvidenceContent | None:
        with self._scope() as s:
            record = s.get(
                EvidenceContentRecord, {"tenant_id": tenant_id, "sha256": normalize_sha256(sha256)}
            )
            return _content(record) if record else None

    def record_access(
        self,
        *,
        tenant_id: str,
        evidence_id: str,
        sha256: str,
        operator_id: str,
        credential_id: str,
        request_id: str | None,
    ) -> None:
        with self._scope() as s:
            s.add(
                EvidenceContentAccessRecord(
                    event_id=str(uuid.uuid4()),
                    tenant_id=tenant_id,
                    evidence_id=evidence_id,
                    sha256=normalize_sha256(sha256),
                    operator_id=operator_id,
                    credential_id=credential_id,
                    request_id=request_id,
                    accessed_at=self._now(),
                )
            )
            s.commit()

    def list_access(self, tenant_id: str, *, evidence_id: str | None = None, limit: int = 100):
        with self._scope() as s:
            stmt = select(EvidenceContentAccessRecord).where(
                EvidenceContentAccessRecord.tenant_id == tenant_id
            )
            if evidence_id:
                stmt = stmt.where(EvidenceContentAccessRecord.evidence_id == evidence_id)
            stmt = stmt.order_by(EvidenceContentAccessRecord.accessed_at.desc()).limit(limit)
            return list(s.scalars(stmt))
