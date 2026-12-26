"""HTTPS client for scripts/rehearse_restore.sh: load data as a collector, read it as an analyst.

Talks to the stack through Caddy, exactly as real collectors and browsers do, and verifies
its certificate. Configuration comes from REHEARSE_* environment variables.
"""

from __future__ import annotations

import hashlib
import json
import os
import ssl
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EVENTS = ROOT / "scenarios" / "initial-access-demo" / "events.jsonl"
TENANT = "acme"
SOURCE = "rehearsal"
SCENES = f"/api/v1/tenants/{TENANT}/attack-scene-projections/1/scenes"

BASE = "https://localhost:" + os.environ.get("REHEARSE_PORT", "443")
context = ssl.create_default_context(cafile=os.environ["REHEARSE_CA"])
opener = urllib.request.build_opener(
    urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=context)
)


def call(method: str, path: str, role: str, body: bytes | None = None) -> tuple[int, bytes]:
    request = urllib.request.Request(BASE + path, data=body, method=method)
    request.add_header("Authorization", "Bearer " + os.environ[f"REHEARSE_{role}_TOKEN"])
    request.add_header("Content-Type", "application/json")
    try:
        with opener.open(request, timeout=30) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


def expect(status: int, body: bytes, *allowed: int) -> None:
    if status not in allowed:
        raise SystemExit(f"unexpected HTTP {status}: {body[:300]!r}")


def observations(suffix: str = "") -> list[tuple[dict, bytes]]:
    result = []
    for line in EVENTS.read_bytes().splitlines():
        raw = line + suffix.encode()
        event = json.loads(line)
        event |= {"id": event["id"] + suffix, "tenant_id": TENANT, "source": SOURCE}
        event["evidence"] = [
            {
                "id": f"ev-{event['id']}",
                "type": "raw_event",
                "source": SOURCE,
                "locator": f"rehearsal://{event['id']}",
                "sha256": hashlib.sha256(raw).hexdigest(),
            }
        ]
        result.append((event, raw))
    return result


def send(suffix: str = "", outcome: str | None = None, *, expected: int = 201) -> None:
    for event, raw in observations(suffix):
        if outcome:
            event["outcome"] = outcome
        path = "/api/v1/evidence-content/" + event["evidence"][0]["sha256"]
        expect(*call("PUT", path, "COLLECTOR", raw), 200, 201)
        body = json.dumps(event).encode()
        expect(*call("POST", "/api/v1/observations", "COLLECTOR", body), expected)


def wait_for_scene(state: str) -> dict:
    items: list = []
    for _ in range(120):
        status, body = call("GET", SCENES, "OPERATOR")
        expect(status, body, 200)
        items = json.loads(body)["items"]
        if items and items[0]["state"] == state:
            return items[0]
        time.sleep(0.5)
    raise SystemExit(f"no scene reached {state}: {items}")


def load() -> None:
    """Observations, evidence, and an analyst decision."""

    send()
    scene = wait_for_scene("confirmed")
    body = json.dumps({"type": "mark_contained", "reason": "rehearsal"}).encode()
    expect(*call("POST", f"{SCENES}/{scene['scene_id']}/actions", "OPERATOR", body), 202)
    wait_for_scene("contained")


def verify() -> None:
    """Existing tokens work, the scene kept its state, and every evidence file downloads."""

    wait_for_scene("contained")
    send(expected=200)  # resending is recognized, so the stored observations are intact
    for event, raw in observations():
        path = f"/api/v1/tenants/{TENANT}/evidence/ev-{event['id']}/content"
        status, body = call("GET", path, "OPERATOR")
        expect(status, body, 200)
        if body != raw:
            raise SystemExit(f"evidence for {event['id']} changed")


if __name__ == "__main__":
    command, *arguments = sys.argv[1:]
    {"load": load, "verify": verify, "send": send}[command](*arguments)
