from __future__ import annotations

from pathlib import Path

from correlis_api.app import create_app
from correlis_api.settings import Settings
from fastapi.testclient import TestClient

ROOT = Path(__file__).parents[1]


def _client(web_dir):
    settings = Settings(
        scenario_dir=ROOT / "scenarios",
        alembic_config_path=ROOT / "alembic.ini",
        web_dir=web_dir,
    )
    return TestClient(create_app(settings))


def _build(tmp_path: Path) -> Path:
    dist = tmp_path / "dist"
    (dist / "assets").mkdir(parents=True)
    (dist / "index.html").write_text("<!doctype html><div id=root></div>")
    (dist / "assets" / "app.js").write_text("console.log('hi')")
    (tmp_path / "secret.txt").write_text("outside the build")
    return dist


def test_web_app_is_served_with_security_headers(tmp_path):
    with _client(_build(tmp_path)) as client:
        root = client.get("/app", follow_redirects=False)
        assert root.status_code == 307 and root.headers["location"] == "/app/"
        index = client.get("/app/")
        assert index.status_code == 200 and "id=root" in index.text
        csp = index.headers["content-security-policy"]
        assert "default-src 'self'" in csp and "frame-ancestors 'none'" in csp
        assert "'unsafe-inline'" not in csp
        assert index.headers["x-content-type-options"] == "nosniff"
        assert index.headers["cache-control"] == "no-cache"
        asset = client.get("/app/assets/app.js")
        assert asset.status_code == 200 and "content-security-policy" in asset.headers
        assert "cache-control" not in asset.headers or asset.headers["cache-control"] != "no-cache"
        assert client.get("/app/missing.js").status_code == 404
        assert client.get("/app/..%2Fsecret.txt").status_code == 404
        api = client.get("/health/live")
        assert api.status_code == 200 and "content-security-policy" not in api.headers


def test_web_app_is_optional(tmp_path):
    with _client(tmp_path / "no-build") as client:
        assert client.get("/app/").status_code == 404
        assert client.get("/health/live").status_code == 200
    with _client(None) as client:
        assert client.get("/app/").status_code == 404
