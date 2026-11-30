"""Names for operator browser-session cookies and the CSRF header."""

from __future__ import annotations

CSRF_HEADER = "X-CSRF-Token"
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


def session_cookie_name(settings) -> str:
    """``__Host-`` binds the cookie to this exact host and path ``/`` when served securely."""

    return "__Host-correlis_session" if settings.session_cookie_secure else "correlis_session"


def csrf_cookie_name(settings) -> str:
    return "__Host-correlis_csrf" if settings.session_cookie_secure else "correlis_csrf"
