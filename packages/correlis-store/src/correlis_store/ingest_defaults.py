"""Server-assigned values for fields a collector leaves out, stable across retries.

Observations are immutable: resending an observation is recognised as the same one only if
its stored payload matches exactly. The schema fills omitted fields with fresh values (a
random ``id``, the current ``ingest_time``, a random evidence ``id`` and ``collected_at``),
so a naive retry used to differ from the first attempt: it was stored twice (no ``id``) or
rejected as a conflict (the times and evidence ids).

``apply_ingest_defaults`` makes those values stable instead:

* an omitted observation ``id`` is derived from the observation's content, so the same
  observation always gets the same id;
* an omitted evidence ``id`` is derived from the evidence's type, source, locator, and hash;
* an omitted ``ingest_time`` or evidence ``collected_at`` is stamped by the server on first
  receipt, and on a retry the repository reuses the stored value before comparing.

Values a collector does send are never changed and are compared exactly as before.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field

from correlis_schema import EvidenceRef, Observation

DERIVED_OBSERVATION_ID_PREFIX = "obs-"
DERIVED_EVIDENCE_ID_PREFIX = "ev-"


@dataclass(frozen=True, slots=True)
class ServerDefaulted:
    """Which server-stamped times the collector left out, so retries can reuse stored ones."""

    ingest_time: bool = False
    evidence_collected_at: frozenset[int] = field(default_factory=frozenset)

    @property
    def any(self) -> bool:
        return self.ingest_time or bool(self.evidence_collected_at)


def _digest(payload: object) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def derive_evidence_id(evidence: EvidenceRef) -> str:
    key = [str(evidence.type), evidence.source, evidence.locator, evidence.sha256.lower()]
    return DERIVED_EVIDENCE_ID_PREFIX + _digest(key)[:32]


def apply_ingest_defaults(observation: Observation) -> tuple[Observation, ServerDefaulted]:
    """Return the observation with stable ids and which server-stamped times were omitted.

    Uses pydantic's record of which fields were actually provided, so it must receive the
    observation as parsed from the request (or a ``model_copy`` of it).
    """

    evidence: list[EvidenceRef] = []
    collected_defaulted: set[int] = set()
    for index, ref in enumerate(observation.evidence):
        provided = ref.model_fields_set
        if "id" not in provided:
            ref = ref.model_copy(update={"id": derive_evidence_id(ref)})
        if "collected_at" not in provided:
            collected_defaulted.add(index)
        evidence.append(ref)
    provided = observation.model_fields_set
    ingest_defaulted = "ingest_time" not in provided
    update: dict[str, object] = {"evidence": evidence}
    if "id" not in provided:
        content = observation.model_dump(mode="json", exclude={"id"})
        if ingest_defaulted:
            content.pop("ingest_time", None)
        content["evidence"] = [
            {
                key: value
                for key, value in ref.model_dump(mode="json").items()
                if not (key == "collected_at" and index in collected_defaulted)
            }
            for index, ref in enumerate(evidence)
        ]
        update["id"] = DERIVED_OBSERVATION_ID_PREFIX + _digest(content)[:32]
    return observation.model_copy(update=update), ServerDefaulted(
        ingest_time=ingest_defaulted, evidence_collected_at=frozenset(collected_defaulted)
    )
