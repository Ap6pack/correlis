"""Run Correlis on this computer with demo data and browser sign-in: ``make try``.

Starts, all bound to 127.0.0.1:
  * a local test sign-in server (scripts/dev_idp.py) with two demo accounts,
  * the Correlis API and web app on http://localhost:8080/app/,
  * the projector worker,
then loads the reference attack scenario through the collector API, and waits.
Press Ctrl+C to stop everything. The data stays in the local PostgreSQL database,
so running it again picks up where you left off.
"""

from __future__ import annotations

import contextlib
import importlib.util
import os
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path
from urllib.error import URLError
from urllib.request import urlopen

ROOT = Path(__file__).resolve().parents[1]
API_PORT = int(os.getenv("CORRELIS_TRY_PORT", "8080"))
IDP_PORT = int(os.getenv("CORRELIS_TRY_IDP_PORT", "9100"))
BASE_URL = f"http://localhost:{API_PORT}"
CLIENT_ID = "correlis-local-try"
TENANT = "demo"


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def fail(message: str) -> None:
    print(f"\n  ✗ {message}\n", file=sys.stderr)
    raise SystemExit(1)


def port_free(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind(("127.0.0.1", port))
        except OSError:
            return False
    return True


def load_env_file(path: Path) -> None:
    """Read KEY=VALUE lines from .env for settings not already in the environment.

    ``make`` reads .env only when it starts, so on a first run, where ``make try`` has
    just created it, the settings are not yet exported.
    """

    if not path.exists():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        if key.strip() and not os.environ.get(key.strip()):
            os.environ[key.strip()] = value.strip()


def preflight():
    from correlis_store import create_database_engine
    from correlis_store.config import env_or_file, explain_database_connection_error
    from sqlalchemy import text

    database_url = env_or_file("CORRELIS_DATABASE_URL")
    pepper = env_or_file("CORRELIS_CREDENTIAL_PEPPER")
    if not database_url or not pepper:
        fail("Settings are missing. Run `make local-setup` first (it creates .env).")
    from sqlalchemy.exc import OperationalError, ProgrammingError

    engine = create_database_engine(database_url)
    try:
        with engine.connect() as connection:
            connection.execute(text("select version_num from alembic_version"))
    except OperationalError as exc:
        fail(explain_database_connection_error(database_url, exc))
    except ProgrammingError:
        fail("The database is reachable but not set up yet. Run `make local-db`, then try again.")
    if not (ROOT / "web" / "dist" / "index.html").exists():
        fail("The web app is not built. Run `make web-install web-build` (needs Node.js 20+).")
    for port, what in ((API_PORT, "the API"), (IDP_PORT, "the test sign-in server")):
        if not port_free(port):
            fail(
                f"Port {port}, needed for {what}, is already in use. Stop whatever uses it "
                "(perhaps an earlier `make run` or `make try`), then try again."
            )
    return engine, pepper


def wait_ready(process: subprocess.Popen, log: Path) -> None:
    deadline = time.time() + 60
    while time.time() < deadline:
        if process.poll() is not None:
            fail(f"The API stopped while starting. Its log:\n\n{log.read_text()[-3000:]}")
        try:
            with urlopen(f"{BASE_URL}/health/ready", timeout=2) as response:
                if response.status == 200:
                    return
        except (URLError, OSError):
            pass
        time.sleep(0.5)
    fail(f"The API did not become ready within 60 seconds. Its log:\n\n{log.read_text()[-3000:]}")


def link_accounts(session_factory, issuer: str) -> None:
    from correlis_store import OperatorRepository, OperatorRole
    from correlis_store.operator_sessions import (
        OidcIdentityAlreadyLinked,
        OperatorSessionRepository,
    )

    operators = OperatorRepository(session_factory)
    if operators.get_operator("demo-admin") is None:
        operators.create_operator(operator_id="demo-admin", display_name="Demo Admin")
    operators.grant_tenant_role("demo-admin", TENANT, OperatorRole.ADMIN, granted_by="make-try")
    identities = OperatorSessionRepository(session_factory)
    for operator_id in ("demo-analyst", "demo-admin"):
        with contextlib.suppress(OidcIdentityAlreadyLinked):
            identities.link_oidc_identity(
                operator_id, issuer=issuer, subject=operator_id, linked_by="make-try"
            )


def main() -> int:
    os.chdir(ROOT)
    # Ctrl+C must always stop everything, even if the shell started us with SIGINT ignored.
    signal.signal(signal.SIGINT, signal.default_int_handler)
    load_env_file(ROOT / ".env")
    print("Checking prerequisites…")
    engine, pepper = preflight()
    dev_idp = _load("dev_idp")
    demo = _load("demo")
    from correlis_store import create_session_factory

    idp = dev_idp.start_dev_idp(
        [
            dev_idp.DevAccount(
                "demo-analyst", "Demo Analyst", "Can investigate and act on scenes."
            ),
            dev_idp.DevAccount(
                "demo-admin", "Demo Admin", "Everything an analyst can do, plus the Admin tab."
            ),
        ],
        port=IDP_PORT,
    )
    env = {
        **os.environ,
        "CORRELIS_OIDC_ISSUER": idp.issuer,
        "CORRELIS_OIDC_CLIENT_ID": CLIENT_ID,
        "CORRELIS_OIDC_REDIRECT_URI": f"{BASE_URL}/auth/callback",
        "CORRELIS_SESSION_COOKIE_SECURE": "false",
        "CORRELIS_WEB_DIR": str(ROOT / "web" / "dist"),
        "CORRELIS_EVIDENCE_DIR": os.getenv("CORRELIS_EVIDENCE_DIR")
        or str(ROOT / ".data" / "evidence"),
    }
    env.pop("CORRELIS_OIDC_CLIENT_SECRET", None)
    log_dir = ROOT / ".data"
    log_dir.mkdir(exist_ok=True)
    api_log = log_dir / "try-api.log"
    worker_log = log_dir / "try-worker.log"
    children: list[subprocess.Popen] = []

    def stop(*_args) -> None:
        for child in children:
            if child.poll() is None:
                child.terminate()
        for child in children:
            try:
                child.wait(timeout=10)
            except subprocess.TimeoutExpired:
                child.kill()
        idp.stop()

    try:
        print("Starting the API…")
        with api_log.open("w") as out:
            children.append(
                subprocess.Popen(
                    [
                        sys.executable,
                        "-m",
                        "uvicorn",
                        "correlis_api.app:app",
                        "--host",
                        "127.0.0.1",
                        "--port",
                        str(API_PORT),
                    ],
                    env=env,
                    stdout=out,
                    stderr=subprocess.STDOUT,
                    # Own session: Ctrl+C reaches only this launcher, which stops children.
                    start_new_session=True,
                )
            )
        wait_ready(children[0], api_log)

        print("Loading the demo scenario…")
        session_factory = create_session_factory(engine)
        result = demo.run_demo(
            demo.urllib_transport(BASE_URL),
            session_factory,
            pepper=pepper,
            log=lambda line: print(f"  {line}"),
        )
        link_accounts(session_factory, idp.issuer)

        print("Starting the projector worker…")
        with worker_log.open("w") as out:
            children.append(
                subprocess.Popen(
                    [
                        sys.executable,
                        "-m",
                        "correlis_api.admin",
                        "worker",
                        "run",
                        "--attack-scene-version",
                        "1",
                    ],
                    env=env,
                    stdout=out,
                    stderr=subprocess.STDOUT,
                    # Own session: Ctrl+C reaches only this launcher, which stops children.
                    start_new_session=True,
                )
            )

        print(
            f"""
  ✓ Correlis is running.

    Open   {BASE_URL}/app/
    Click  Sign in, then choose Demo Analyst (or Demo Admin to see the Admin tab).

    The demo tenant contains the example attack, {result.scene["title"]}.
    docs/GUIDE.md explains every screen and what to try.

    Logs: {api_log.relative_to(ROOT)}, {worker_log.relative_to(ROOT)}
    Press Ctrl+C to stop.
"""
        )
        signal.signal(signal.SIGTERM, lambda *_: (_ for _ in ()).throw(KeyboardInterrupt()))
        while all(child.poll() is None for child in children):
            time.sleep(1)
        fail(
            "A Correlis process stopped unexpectedly. "
            f"See {api_log.relative_to(ROOT)} and {worker_log.relative_to(ROOT)}."
        )
    except KeyboardInterrupt:
        print("\nStopping…")
    finally:
        stop()
    print("Stopped. Your demo data is kept; `make try` starts it again.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
