"""Read settings that may hold secrets from the environment or from a file.

``NAME`` is read directly; ``NAME_FILE`` names a file (such as a Docker or
Kubernetes secret) whose contents are the value, with one trailing newline
removed. Setting both is an error, so a stale variable cannot silently win.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from pathlib import Path

SECRET_SETTINGS = (
    "CORRELIS_DATABASE_URL",
    "CORRELIS_CREDENTIAL_PEPPER",
    "CORRELIS_OIDC_CLIENT_SECRET",
)
MAX_SECRET_FILE_BYTES = 64 * 1024


class SecretSettingError(ValueError):
    pass


def env_or_file(name: str, environ: Mapping[str, str] | None = None) -> str | None:
    """Return the value of ``name`` or of the file named by ``name + "_FILE"``.

    Empty values count as unset. Error messages name the variable and path but
    never include file contents.
    """

    env = os.environ if environ is None else environ
    direct = env.get(name) or None
    path = env.get(f"{name}_FILE") or None
    if direct is not None and path is not None:
        raise SecretSettingError(f"set only one of {name} and {name}_FILE")
    if path is None:
        return direct
    file = Path(path)
    try:
        size = file.stat().st_size
        if size > MAX_SECRET_FILE_BYTES:
            raise SecretSettingError(f"{name}_FILE is larger than {MAX_SECRET_FILE_BYTES} bytes")
        value = file.read_text(encoding="utf-8")
    except OSError as exc:
        raise SecretSettingError(f"{name}_FILE could not be read: {path}") from exc
    except UnicodeDecodeError as exc:
        raise SecretSettingError(f"{name}_FILE is not UTF-8 text: {path}") from exc
    if value.endswith("\r\n"):
        value = value[:-2]
    elif value.endswith("\n"):
        value = value[:-1]
    return value or None


def explain_database_connection_error(database_url: str, error: BaseException) -> str:
    """A plain explanation of a failed database connection, without the password."""

    from sqlalchemy.engine import make_url

    try:
        url = make_url(database_url)
        where = f"{url.host or 'localhost'}:{url.port or 5432}"
        who = url.username or "(no user)"
        local = (url.host or "localhost") in ("localhost", "127.0.0.1", "::1")
        port = url.port or 5432
    except Exception:
        where, who, local, port = "the configured server", "the configured user", False, 5432
    text = str(getattr(error, "orig", None) or error)
    lines = [f"Could not connect to PostgreSQL at {where} as {who}."]
    if "password authentication failed" in text or "does not exist" in text:
        lines.append("A database server answered, but rejected this user or password.")
        if local:
            lines += [
                "On your own computer this usually means one of two things:",
                f"  1. Another PostgreSQL installed on this computer is using port {port}, so the",
                "     connection reached it instead of Correlis's database. See what it is:",
                f"       sudo ss -ltnp 'sport = :{port}'",
                "     Stop it while you use Correlis (sudo systemctl stop postgresql), or give",
                "     Correlis's database another port, keeping the other one running:",
                f"       sed -i 's#@localhost:{port}/#@localhost:55432/#' .env && "
                "echo CORRELIS_DB_PORT=55432 >> .env",
                "       docker compose down && make local-db",
                "  2. Correlis's database was first created with a different password. Reset it",
                "     (this deletes the local Correlis database): docker compose down -v",
            ]
        else:
            lines.append("Check the user and password in CORRELIS_DATABASE_URL.")
    elif "Connection refused" in text or "could not connect" in text.lower() or "timeout" in text:
        lines.append(
            "Nothing answered. Start the database with `make local-db` (needs Docker running)."
            if local
            else "Nothing answered. Check that the server is running and reachable from here."
        )
    else:
        lines.append(f"The error was: {text.splitlines()[0] if text else type(error).__name__}")
    return "\n".join(lines)
