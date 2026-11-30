"""Server-sent change notifications for the operator web app.

``GET /api/v1/tenants/{tenant_id}/events`` streams *invalidations*, not data:
which Attack Scenes changed and which scenes or relationships received analyst
actions. Browsers refetch the affected views through the ordinary authorized
read APIs, so the stream never widens what an operator can see and a missed
event only costs freshness. Every (re)connect starts with ``ready``, after which
clients refetch once; there is no replay cursor to trust or forge.

The stream rechecks the credential and tenant grant periodically and closes when
either lapses, is capped per operator and in total, and ends after a bounded
lifetime so EventSource reconnects through full authentication.
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import AsyncIterator, Awaitable, Callable
from datetime import timedelta
from functools import partial
from typing import Annotated

import anyio
from correlis_store import (
    AuthenticatedOperatorPrincipal,
    OperatorRole,
    OperatorTenantContext,
    SceneChangeTracker,
    TenantChangeFeed,
    is_operator_tenant_access_active,
)
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import StreamingResponse
from starlette.background import BackgroundTask

from .operator_auth import get_authenticated_operator, require_tenant_role
from .request_context import get_request_id
from .sse import encode_sse_comment, encode_sse_event
from .stream_connections import ObservationStreamConnectionLimiter

logger = logging.getLogger(__name__)
router = APIRouter(tags=["operator events"])

SCENE_OVERLAP = timedelta(seconds=30)
MAX_ITEMS_PER_POLL = 200
DEFAULT_LIFETIME_SECONDS = 1800.0
CAPACITY = {
    "code": "operator_stream_capacity",
    "message": "Too many open event streams; close another tab or retry shortly.",
}
UNAVAILABLE = {
    "code": "operator_stream_unavailable",
    "message": "The event stream is temporarily unavailable.",
}
Viewer = Annotated[OperatorTenantContext, Depends(require_tenant_role(OperatorRole.VIEWER))]


def install_operator_event_limiter(state, settings) -> None:
    state.operator_event_limiter = ObservationStreamConnectionLimiter(
        max_connections=settings.operator_stream_max_connections,
        max_connections_per_collector=settings.operator_stream_max_connections_per_operator,
    )


class OperatorEventRuntime:
    def __init__(
        self,
        *,
        feed: TenantChangeFeed,
        access_active: Callable[[], bool],
        poll_seconds: float,
        heartbeat_seconds: float,
        auth_recheck_seconds: float,
        lifetime_seconds: float,
        monotonic_clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
        run_sync: Callable[..., Awaitable] = anyio.to_thread.run_sync,
    ) -> None:
        self._feed = feed
        self._access_active = access_active
        self._poll = poll_seconds
        self._heartbeat = heartbeat_seconds
        self._recheck = auth_recheck_seconds
        self._lifetime = lifetime_seconds
        self._now = monotonic_clock
        self._sleep = sleep
        self._run = run_sync

    async def events(self, *, request, tenant_id: str, request_id: str) -> AsyncIterator[bytes]:
        feed = self._feed

        def closed(code: str, message: str) -> bytes:
            return encode_sse_event(
                event="stream_closed",
                data={"code": code, "message": message, "request_id": request_id},
            )

        try:
            position = await self._run(feed.ingest_position, tenant_id)
            tracker = SceneChangeTracker(
                overlap=SCENE_OVERLAP,
                watermark=await self._run(feed.latest_scene_update, tenant_id),
            )
            tracker.prime(
                await self._run(
                    partial(
                        feed.scenes_updated_since,
                        tenant_id,
                        tracker.since,
                        limit=MAX_ITEMS_PER_POLL * 5,
                    )
                )
            )
        except Exception as exc:
            logger.warning(
                "operator event stream failure",
                extra={
                    "request_id": request_id,
                    "tenant_id": tenant_id,
                    "operation": "start",
                    "exception_type": type(exc).__name__,
                },
            )
            yield encode_sse_event(
                event="stream_error", data={**UNAVAILABLE, "request_id": request_id}
            )
            return

        started = last_emit = self._now()
        next_auth = started + self._recheck
        yield encode_sse_event(
            event="ready",
            retry_ms=3000,
            data={"request_id": request_id, "tenant_id": tenant_id},
        )
        while True:
            if await request.is_disconnected():
                return
            now = self._now()
            if now - started >= self._lifetime:
                yield closed("stream_lifetime_reached", "Reconnect to continue receiving events.")
                return
            try:
                if now >= next_auth:
                    if not await self._run(self._access_active):
                        yield closed(
                            "operator_access_inactive",
                            "Operator authentication or tenant access is no longer active.",
                        )
                        return
                    next_auth = now + self._recheck
                page = await self._run(
                    partial(feed.actions_after, tenant_id, position, limit=MAX_ITEMS_PER_POLL)
                )
                scenes = await self._run(
                    partial(
                        feed.scenes_updated_since,
                        tenant_id,
                        tracker.since,
                        limit=MAX_ITEMS_PER_POLL,
                    )
                )
            except Exception as exc:
                logger.warning(
                    "operator event stream failure",
                    extra={
                        "request_id": request_id,
                        "tenant_id": tenant_id,
                        "operation": "poll",
                        "exception_type": type(exc).__name__,
                    },
                )
                yield encode_sse_event(
                    event="stream_error", data={**UNAVAILABLE, "request_id": request_id}
                )
                return
            position = page.position
            fresh = tracker.accept(scenes)
            if page.truncated or len(scenes) >= MAX_ITEMS_PER_POLL:
                # Too much changed to list; clients refetch everything they show.
                if len(scenes) >= MAX_ITEMS_PER_POLL:
                    latest = await self._run(feed.latest_scene_update, tenant_id)
                    tracker = SceneChangeTracker(overlap=SCENE_OVERLAP, watermark=latest)
                yield encode_sse_event(event="resync", data={"reason": "too_many_changes"})
                last_emit = self._now()
            else:
                if fresh:
                    yield encode_sse_event(
                        event="scenes_changed",
                        data={
                            "scenes": [
                                {
                                    "projection_version": s.projection_version,
                                    "scene_id": s.scene_id,
                                    "state": s.state,
                                }
                                for s in fresh
                            ]
                        },
                    )
                    last_emit = self._now()
                if page.actions:
                    yield encode_sse_event(
                        event="actions_recorded",
                        data={
                            "actions": [
                                {
                                    "target_type": a.target_type,
                                    "target_id": a.target_id,
                                    "action_type": a.action_type,
                                }
                                for a in page.actions
                            ]
                        },
                    )
                    last_emit = self._now()
            if self._now() - last_emit >= self._heartbeat:
                yield encode_sse_comment()
                last_emit = self._now()
            await self._sleep(self._poll)


@router.get("/api/v1/tenants/{tenant_id}/events")
async def stream_operator_events(
    request: Request,
    ctx: Viewer,
    principal: Annotated[AuthenticatedOperatorPrincipal, Depends(get_authenticated_operator)],
) -> StreamingResponse:
    """Stream change notifications for the tenant as server-sent events."""

    factory = request.app.state.database_session_factory
    if factory is None:
        raise HTTPException(status_code=503, detail=UNAVAILABLE)
    settings = request.app.state.settings
    limiter: ObservationStreamConnectionLimiter = request.app.state.operator_event_limiter
    lease = await limiter.try_acquire(tenant_id="*", collector_id=f"operator:{ctx.operator_id}")
    if lease is None:
        raise HTTPException(status_code=429, detail=CAPACITY, headers={"Retry-After": "10"})
    try:
        return _stream_response(request, ctx, principal, factory, settings, lease)
    except BaseException:
        await lease.release()
        raise


def _stream_response(request, ctx, principal, factory, settings, lease) -> StreamingResponse:
    browser_session = getattr(request.state, "operator_auth_method", None) == "session"

    def access_active() -> bool:
        with factory() as session:
            return is_operator_tenant_access_active(
                session,
                principal,
                ctx.tenant_id,
                OperatorRole.VIEWER,
                browser_session=browser_session,
            )

    runtime = OperatorEventRuntime(
        feed=TenantChangeFeed(factory),
        access_active=access_active,
        poll_seconds=settings.operator_stream_poll_seconds,
        heartbeat_seconds=settings.stream_heartbeat_seconds,
        auth_recheck_seconds=settings.stream_auth_recheck_seconds,
        lifetime_seconds=getattr(
            request.app.state, "operator_stream_lifetime_seconds", DEFAULT_LIFETIME_SECONDS
        ),
    )
    return StreamingResponse(
        runtime.events(
            request=request, tenant_id=ctx.tenant_id, request_id=get_request_id(request)
        ),
        media_type="text/event-stream; charset=utf-8",
        headers={
            "Cache-Control": "no-cache, no-transform",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
        background=BackgroundTask(lease.release),
    )
