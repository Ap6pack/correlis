"""Serve the built investigation web application at ``/app``.

The app is a static bundle from ``web/`` (``npm run build``). It is mounted only
when its directory exists, so API-only deployments are unaffected. Responses
under ``/app`` carry a strict Content-Security-Policy: the bundle has no inline
scripts or styles and talks only to this origin.
"""

from __future__ import annotations

import logging
from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles

logger = logging.getLogger(__name__)

WEB_PREFIX = "/app"
SECURITY_HEADERS = {
    "content-security-policy": (
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
        "connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none'; "
        "form-action 'self'; frame-ancestors 'none'"
    ),
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
    "x-frame-options": "DENY",
    "cross-origin-opener-policy": "same-origin",
}


class WebSecurityHeadersMiddleware:
    """Add browser security headers to responses under ``/app``."""

    def __init__(self, app, prefix: str = WEB_PREFIX):
        self.app = app
        self.prefix = prefix

    async def __call__(self, scope, receive, send):
        path = scope.get("path", "")
        if scope["type"] != "http" or not (
            path == self.prefix or path.startswith(self.prefix + "/")
        ):
            await self.app(scope, receive, send)
            return

        async def send_with_headers(message):
            if message["type"] == "http.response.start":
                headers = [
                    (k, v)
                    for k, v in message.get("headers", [])
                    if k.decode().lower() not in SECURITY_HEADERS
                ]
                headers += [(k.encode(), v.encode()) for k, v in SECURITY_HEADERS.items()]
                if path in (self.prefix, self.prefix + "/", self.prefix + "/index.html"):
                    headers.append((b"cache-control", b"no-cache"))
                message = {**message, "headers": headers}
            await send(message)

        await self.app(scope, receive, send_with_headers)


def mount_web_app(api: FastAPI, web_dir: Path | None) -> bool:
    """Mount the built web app if ``web_dir`` holds an ``index.html``; return whether it did."""

    if web_dir is None or not (web_dir / "index.html").is_file():
        logger.info("web application not mounted: no build found at %s", web_dir)
        return False

    @api.get(WEB_PREFIX, include_in_schema=False)
    async def web_root() -> RedirectResponse:
        return RedirectResponse(f"{WEB_PREFIX}/", status_code=307)

    api.mount(WEB_PREFIX, StaticFiles(directory=web_dir, html=True), name="web")
    api.add_middleware(WebSecurityHeadersMiddleware)
    return True
