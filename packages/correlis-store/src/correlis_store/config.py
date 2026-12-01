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
