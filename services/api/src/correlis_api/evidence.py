"""Raw evidence content: collector upload and audited operator download.

Collectors upload the bytes an ``EvidenceRef`` points at with ``PUT
/api/v1/evidence-content/{sha256}``. The body streams to storage while it is
hashed and size-checked; mismatches are rejected and identical re-uploads are
idempotent. Operators read evidence metadata and download content through
tenant-guarded routes. Raw evidence is untrusted, so downloads are always sent
as ``application/octet-stream`` attachments with ``nosniff`` and a sandboxing
CSP, never rendered inline. Every download is recorded.
"""

from __future__ import annotations

import logging
from datetime import datetime
from typing import Annotated, Any

from correlis_store import (
    AuthenticatedCollectorPrincipal,
    AuthenticatedOperatorPrincipal,
    EvidenceContentRepository,
    EvidenceContentStore,
    EvidenceHashMismatch,
    EvidenceIntegrityError,
    EvidenceTooLarge,
    ObservationRepository,
    OperatorRole,
    OperatorTenantContext,
    normalize_media_type,
)
from fastapi import APIRouter, Depends, HTTPException, Path, Request, Response
from fastapi.concurrency import run_in_threadpool
from pydantic import BaseModel
from sqlalchemy.orm import Session

from .collector_auth import get_authenticated_collector
from .dependencies import get_database_session
from .operator_auth import NOT_FOUND, get_authenticated_operator, require_tenant_role
from .request_context import get_request_id

logger = logging.getLogger(__name__)
router = APIRouter(tags=["evidence"])

SHA256_PATH = Annotated[str, Path(pattern=r"^[A-Fa-f0-9]{64}$")]
EVIDENCE_ID_PATH = Annotated[str, Path(pattern=r"^[^/\x00-\x1f\x7f]{1,128}$")]
Viewer = Annotated[OperatorTenantContext, Depends(require_tenant_role(OperatorRole.VIEWER))]

NOT_CONFIGURED = {
    "code": "evidence_storage_not_configured",
    "message": "Evidence content storage is not configured.",
}
DOWNLOAD_HEADERS = {
    "Content-Type": "application/octet-stream",
    "X-Content-Type-Options": "nosniff",
    "Content-Security-Policy": "sandbox; default-src 'none'",
    "Cache-Control": "no-store",
    "Referrer-Policy": "no-referrer",
}


def install_evidence_store(state, settings) -> None:
    state.evidence_store = (
        EvidenceContentStore(settings.evidence_dir) if settings.evidence_dir is not None else None
    )


def _store(request: Request) -> EvidenceContentStore:
    store = getattr(request.app.state, "evidence_store", None)
    if store is None:
        raise HTTPException(status_code=503, detail=NOT_CONFIGURED)
    return store


class EvidenceUploadResponse(BaseModel):
    request_id: str
    sha256: str
    size_bytes: int
    media_type: str
    disposition: str


@router.put("/api/v1/evidence-content/{sha256}", response_model=EvidenceUploadResponse)
async def upload_evidence_content(
    request: Request,
    response: Response,
    sha256: SHA256_PATH,
    principal: Annotated[AuthenticatedCollectorPrincipal, Depends(get_authenticated_collector)],
) -> EvidenceUploadResponse:
    """Store raw evidence bytes for the collector's tenant, addressed by their SHA-256."""

    store = _store(request)
    limit = request.app.state.settings.evidence_max_bytes
    declared = request.headers.get("content-length")
    if declared is not None and declared.isdigit() and int(declared) > limit:
        raise HTTPException(
            status_code=413,
            detail={"code": "evidence_content_too_large", "message": f"limit is {limit} bytes"},
        )
    sha256 = sha256.lower()
    writer = store.writer(principal.tenant_id, sha256, max_bytes=limit)
    try:
        async for chunk in request.stream():
            writer.write(chunk)
        await run_in_threadpool(writer.finish)
    except EvidenceTooLarge as exc:
        raise HTTPException(
            status_code=413, detail={"code": exc.code, "message": str(exc)}
        ) from exc
    except EvidenceHashMismatch as exc:
        raise HTTPException(
            status_code=422, detail={"code": exc.code, "message": str(exc)}
        ) from exc
    except BaseException:
        writer.abort()
        raise

    factory = request.app.state.database_session_factory
    content, created = await run_in_threadpool(
        EvidenceContentRepository(factory).record_content,
        principal.tenant_id,
        sha256,
        size_bytes=writer.size,
        media_type=normalize_media_type(request.headers.get("content-type")),
        collector_id=principal.collector_id,
    )
    response.status_code = 201 if created else 200
    return EvidenceUploadResponse(
        request_id=get_request_id(request),
        sha256=content.sha256,
        size_bytes=content.size_bytes,
        media_type=content.media_type,
        disposition="created" if created else "existing",
    )


class EvidenceContentInfo(BaseModel):
    available: bool
    size_bytes: int | None
    media_type: str | None
    stored_at: datetime | None


class EvidenceReadResponse(BaseModel):
    request_id: str
    tenant_id: str
    evidence_id: str
    type: str
    source: str
    locator: str
    sha256: str
    collected_at: datetime
    metadata: dict[str, Any]
    content: EvidenceContentInfo


def _evidence_ref(session: Session, tenant_id: str, evidence_id: str):
    evidence = ObservationRepository(session).get_evidence(tenant_id, evidence_id)
    if evidence is None:
        raise HTTPException(status_code=404, detail=NOT_FOUND)
    return evidence


@router.get(
    "/api/v1/tenants/{tenant_id}/evidence/{evidence_id}", response_model=EvidenceReadResponse
)
def get_evidence(
    request: Request,
    ctx: Viewer,
    session: Annotated[Session, Depends(get_database_session)],
    evidence_id: EVIDENCE_ID_PATH,
) -> EvidenceReadResponse:
    evidence = _evidence_ref(session, ctx.tenant_id, evidence_id)
    content = EvidenceContentRepository(session).get_content(ctx.tenant_id, evidence.sha256)
    store = getattr(request.app.state, "evidence_store", None)
    available = (
        content is not None and store is not None and store.exists(ctx.tenant_id, content.sha256)
    )
    return EvidenceReadResponse(
        request_id=get_request_id(request),
        tenant_id=ctx.tenant_id,
        evidence_id=evidence.id,
        type=str(evidence.type),
        source=evidence.source,
        locator=evidence.locator,
        sha256=evidence.sha256.lower(),
        collected_at=evidence.collected_at,
        metadata=dict(evidence.metadata),
        content=EvidenceContentInfo(
            available=available,
            size_bytes=content.size_bytes if content else None,
            media_type=content.media_type if content else None,
            stored_at=content.stored_at if content else None,
        ),
    )


@router.get("/api/v1/tenants/{tenant_id}/evidence/{evidence_id}/content")
def download_evidence_content(
    request: Request,
    ctx: Viewer,
    principal: Annotated[AuthenticatedOperatorPrincipal, Depends(get_authenticated_operator)],
    session: Annotated[Session, Depends(get_database_session)],
    evidence_id: EVIDENCE_ID_PATH,
) -> Response:
    """Return verified raw evidence as a download, and record the access."""

    store = _store(request)
    evidence = _evidence_ref(session, ctx.tenant_id, evidence_id)
    sha256 = evidence.sha256.lower()
    repo = EvidenceContentRepository(session)
    if repo.get_content(ctx.tenant_id, sha256) is None or not store.exists(ctx.tenant_id, sha256):
        raise HTTPException(status_code=404, detail=NOT_FOUND)
    try:
        data = store.read_verified(ctx.tenant_id, sha256)
    except EvidenceIntegrityError as exc:
        logger.error("evidence integrity failure tenant=%s sha256=%s", ctx.tenant_id, sha256)
        raise HTTPException(
            status_code=500,
            detail={"code": exc.code, "message": "Stored evidence failed verification."},
        ) from exc
    repo.record_access(
        tenant_id=ctx.tenant_id,
        evidence_id=evidence.id,
        sha256=sha256,
        operator_id=principal.operator_id,
        credential_id=principal.credential_id,
        request_id=get_request_id(request),
    )
    headers = {
        **DOWNLOAD_HEADERS,
        "Content-Disposition": f'attachment; filename="evidence-{sha256[:16]}.bin"',
        "X-Correlis-Evidence-SHA256": sha256,
    }
    return Response(content=data, headers=headers, media_type="application/octet-stream")
