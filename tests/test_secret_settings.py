from __future__ import annotations

import pytest
from correlis_api.settings import Settings
from correlis_store.config import SecretSettingError, env_or_file


def test_env_or_file_reads_values_and_files(tmp_path):
    secret = tmp_path / "pepper"
    secret.write_text("from-a-file\n")
    assert env_or_file("X", {"X": "direct"}) == "direct"
    assert env_or_file("X", {"X_FILE": str(secret)}) == "from-a-file"
    assert env_or_file("X", {}) is None
    assert env_or_file("X", {"X": ""}) is None
    crlf = tmp_path / "crlf"
    crlf.write_bytes(b"value\r\n")
    assert env_or_file("X", {"X_FILE": str(crlf)}) == "value"
    keep = tmp_path / "keep"
    keep.write_text("  spaced value  \n\n")
    assert env_or_file("X", {"X_FILE": str(keep)}) == "  spaced value  \n", (
        "only one newline is removed"
    )


def test_env_or_file_errors_never_echo_contents(tmp_path):
    secret = tmp_path / "pepper"
    secret.write_text("super-secret-value")
    with pytest.raises(SecretSettingError, match="only one of X and X_FILE") as both:
        env_or_file("X", {"X": "a", "X_FILE": str(secret)})
    assert "super-secret" not in str(both.value)
    with pytest.raises(SecretSettingError, match="could not be read"):
        env_or_file("X", {"X_FILE": str(tmp_path / "missing")})
    big = tmp_path / "big"
    big.write_bytes(b"x" * (64 * 1024 + 1))
    with pytest.raises(SecretSettingError, match="larger than"):
        env_or_file("X", {"X_FILE": str(big)})
    binary = tmp_path / "binary"
    binary.write_bytes(b"\xff\xfe\x00")
    with pytest.raises(SecretSettingError, match="not UTF-8"):
        env_or_file("X", {"X_FILE": str(binary)})


def test_settings_load_secrets_from_files(tmp_path, monkeypatch):
    for name in (
        "CORRELIS_DATABASE_URL",
        "CORRELIS_CREDENTIAL_PEPPER",
        "CORRELIS_OIDC_CLIENT_SECRET",
    ):
        monkeypatch.delenv(name, raising=False)
    files = {
        "CORRELIS_DATABASE_URL": "postgresql+psycopg://u:p@db:5432/correlis",
        "CORRELIS_CREDENTIAL_PEPPER": "p" * 48,
        "CORRELIS_OIDC_CLIENT_SECRET": "oidc-secret",
    }
    for name, value in files.items():
        path = tmp_path / name
        path.write_text(value + "\n")
        monkeypatch.setenv(f"{name}_FILE", str(path))
    settings = Settings.from_env()
    assert settings.database_url == files["CORRELIS_DATABASE_URL"]
    assert settings.credential_pepper == files["CORRELIS_CREDENTIAL_PEPPER"]
    assert settings.oidc_client_secret == "oidc-secret"
    assert "p" * 48 not in repr(settings)

    monkeypatch.setenv("CORRELIS_CREDENTIAL_PEPPER", "q" * 48)
    with pytest.raises(
        ValueError, match="CORRELIS_CREDENTIAL_PEPPER and CORRELIS_CREDENTIAL_PEPPER_FILE"
    ):
        Settings.from_env()
