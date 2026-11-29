"""Continuously run the projector chain behind configured Attack Scene projections.

Each Attack Scene projection version pins exact entity, relationship, and
correlation projection versions. The worker runs those projectors in dependency
order (entity, relationship, correlation, Attack Scene), one bounded batch each
per cycle, through the same transactional :class:`ProjectionRunner` that the
admin CLI uses. It adds no new projection semantics:

* A step runs only when every upstream step in its chain reported ``caught_up``
  in the same cycle, so downstream projectors never run ahead of their inputs.
* A dependency-not-ready error (an observation that arrived between the
  upstream and downstream runs) means "wait"; the batch is rolled back by the
  runner and retried on a later cycle.
* ``failed``, ``blocked``, and ``paused`` stop that chain's downstream steps.
  The worker never retries a poison failure; that stays an explicit operator
  action (``correlis-admin <projector> run --retry-failed``).
* A projector locked by another runner (for example a manual CLI run) is
  skipped for the cycle.
* Projectors shared by several chains run once per cycle.
"""

from __future__ import annotations

import logging
import threading
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from enum import StrEnum

from sqlalchemy.orm import Session, sessionmaker

from .attack_scene_planner import AttackSceneDependencyNotReady
from .attack_scene_policy import resolve_attack_scene_policy
from .attack_scene_projection import AttackSceneProjectionConfig
from .attack_scene_projection_handler import AttackSceneProjectionHandler
from .attack_scene_projection_repository import AttackSceneProjectionRepository
from .correlation_projection import CorrelationDependencyNotReady, CorrelationProjectionHandler
from .correlation_repository import CorrelationRepository
from .correlation_rules import resolve_correlation_rule_registry
from .correlations import CorrelationProjectionConfig
from .entity_projection import EntityProjectionHandler
from .projection_runner import ProjectionRunner
from .projections import (
    ProjectionInvariantError,
    ProjectionRunOutcome,
    ProjectionRunResult,
    ProjectorBusy,
    ProjectorIdentity,
)
from .relationship_projection import RelationshipProjectionHandler

logger = logging.getLogger("correlis.worker")

SessionFactory = sessionmaker[Session] | Callable[[], Session]


class ProjectorConfigurationError(RuntimeError):
    pass


def correlation_handler_for(config: CorrelationProjectionConfig) -> CorrelationProjectionHandler:
    """Build the handler for a stored correlation configuration, verifying its manifest."""

    registry = resolve_correlation_rule_registry(config.ruleset_name, config.ruleset_version)
    if (
        config.rule_manifest_sha256 != registry.manifest_sha256()
        or config.rule_manifest != registry.manifest()
    ):
        raise ProjectorConfigurationError(
            "stored correlation rule manifest does not match built-in registry"
        )
    return CorrelationProjectionHandler(
        projection_version=config.identity.version,
        relationship_projection_version=config.relationship_projection_version,
        rule_registry=registry,
    )


def attack_scene_handler_for(config: AttackSceneProjectionConfig) -> AttackSceneProjectionHandler:
    """Build the handler for a stored Attack Scene configuration, verifying its policy."""

    policy = resolve_attack_scene_policy(config.policy_name, config.policy_version)
    if (
        config.policy_manifest_sha256 != policy.manifest_sha256()
        or config.policy_manifest != policy.manifest
    ):
        raise ProjectorConfigurationError(
            "stored attack scene policy manifest does not match built-in catalog"
        )
    return AttackSceneProjectionHandler(config=config)


@dataclass(frozen=True, slots=True)
class ChainStep:
    identity: ProjectorIdentity
    handler: object


def build_attack_scene_chain(
    session_factory: SessionFactory, attack_scene_version: str
) -> list[ChainStep]:
    """Resolve the four-step projector chain pinned by one Attack Scene configuration."""

    scene_config = AttackSceneProjectionRepository(session_factory).get_projection_config(
        attack_scene_version
    )
    if scene_config is None:
        raise ProjectorConfigurationError(
            f"attack scene projection version {attack_scene_version} is not registered"
        )
    correlation_config = CorrelationRepository(session_factory).get_projection_config(
        scene_config.correlation_projection_version
    )
    if correlation_config is None:
        raise ProjectorConfigurationError(
            "correlation projection version "
            f"{scene_config.correlation_projection_version} is not registered"
        )
    if (
        correlation_config.relationship_projection_version
        != scene_config.relationship_projection_version
    ):
        raise ProjectorConfigurationError(
            "attack scene and correlation configurations name different relationship graphs"
        )
    handlers = [
        EntityProjectionHandler(projection_version=scene_config.entity_projection_version),
        RelationshipProjectionHandler(
            projection_version=scene_config.relationship_projection_version
        ),
        correlation_handler_for(correlation_config),
        attack_scene_handler_for(scene_config),
    ]
    return [ChainStep(h.projector_identity, h) for h in handlers]


class StepStatus(StrEnum):
    ADVANCED = "advanced"
    CAUGHT_UP = "caught_up"
    FAILED = "failed"
    PAUSED = "paused"
    BLOCKED = "blocked"
    WAITING = "waiting"
    BUSY = "busy"
    SKIPPED = "skipped"
    ERROR = "error"


_OUTCOME_STATUS = {
    ProjectionRunOutcome.ADVANCED: StepStatus.ADVANCED,
    ProjectionRunOutcome.CAUGHT_UP: StepStatus.CAUGHT_UP,
    ProjectionRunOutcome.FAILED: StepStatus.FAILED,
    ProjectionRunOutcome.PAUSED: StepStatus.PAUSED,
    ProjectionRunOutcome.BLOCKED: StepStatus.BLOCKED,
}


_HALTED = frozenset({StepStatus.FAILED, StepStatus.ERROR, StepStatus.BLOCKED})
"""Statuses that need operator attention; logged as errors once per change."""
_STALLED = frozenset({StepStatus.PAUSED, StepStatus.BUSY})
"""Statuses that clear on their own or by an operator resume; logged once per change."""


@dataclass(frozen=True, slots=True)
class StepReport:
    identity: ProjectorIdentity
    status: StepStatus
    processed: int = 0
    detail: str | None = None


@dataclass(frozen=True, slots=True)
class CycleReport:
    steps: tuple[StepReport, ...]

    @property
    def processed(self) -> int:
        return sum(step.processed for step in self.steps)

    @property
    def idle(self) -> bool:
        """True when no step made progress, so the worker should sleep."""

        return self.processed == 0


@dataclass
class ProjectionWorker:
    session_factory: SessionFactory
    chains: list[list[ChainStep]]
    batch_limit: int = 100
    idle_seconds: float = 2.0
    sleep: Callable[[float], None] = time.sleep
    _last_status: dict[ProjectorIdentity, StepStatus] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not 1 <= self.batch_limit <= 500:
            raise ValueError("batch_limit must be between 1 and 500")
        if self.idle_seconds < 0:
            raise ValueError("idle_seconds must be non-negative")
        if not self.chains:
            raise ValueError("at least one projector chain is required")

    @classmethod
    def for_attack_scene_versions(
        cls, session_factory: SessionFactory, versions: Iterable[str], **kwargs
    ) -> ProjectionWorker:
        chains = [build_attack_scene_chain(session_factory, v) for v in dict.fromkeys(versions)]
        return cls(session_factory=session_factory, chains=chains, **kwargs)

    def _run_step(self, step: ChainStep) -> StepReport:
        try:
            result: ProjectionRunResult = ProjectionRunner(self.session_factory).run_batch(
                step.identity, step.handler, limit=self.batch_limit
            )
        except (CorrelationDependencyNotReady, AttackSceneDependencyNotReady) as exc:
            return StepReport(step.identity, StepStatus.WAITING, detail=str(exc))
        except ProjectorBusy as exc:
            return StepReport(step.identity, StepStatus.BUSY, detail=str(exc))
        except ProjectionInvariantError as exc:
            return StepReport(step.identity, StepStatus.ERROR, detail=str(exc))
        return StepReport(step.identity, _OUTCOME_STATUS[result.outcome], result.processed_count)

    def run_cycle(self) -> CycleReport:
        """Run one bounded batch per projector, in dependency order, at most once each."""

        done: dict[ProjectorIdentity, StepReport] = {}
        ordered: list[StepReport] = []
        for chain in self.chains:
            upstream_ready = True
            for step in chain:
                report = done.get(step.identity)
                if report is None:
                    if upstream_ready:
                        report = self._run_step(step)
                    else:
                        report = StepReport(step.identity, StepStatus.SKIPPED)
                    done[step.identity] = report
                    ordered.append(report)
                upstream_ready = upstream_ready and report.status == StepStatus.CAUGHT_UP
        cycle = CycleReport(tuple(ordered))
        self._log(cycle)
        return cycle

    def _log(self, cycle: CycleReport) -> None:
        for step in cycle.steps:
            name = f"{step.identity.name}/{step.identity.version}"
            previous = self._last_status.get(step.identity)
            if step.processed:
                logger.info(
                    "projector %s processed=%d status=%s", name, step.processed, step.status
                )
            changed = previous != step.status
            if step.status in _HALTED and changed:
                logger.error(
                    "projector halted %s status=%s detail=%s", name, step.status, step.detail
                )
            elif step.status in _STALLED and changed:
                logger.warning("projector %s status=%s", name, step.status)
            if step.status != StepStatus.SKIPPED:
                self._last_status[step.identity] = step.status

    def run_forever(
        self, stop: threading.Event | None = None, *, max_cycles: int | None = None
    ) -> int:
        """Run cycles until ``stop`` is set or ``max_cycles`` is reached; return cycles run."""

        stop = stop or threading.Event()
        cycles = 0
        while not stop.is_set() and (max_cycles is None or cycles < max_cycles):
            cycle = self.run_cycle()
            cycles += 1
            if cycle.idle and not stop.is_set():
                if self.sleep is time.sleep:
                    stop.wait(self.idle_seconds)
                else:
                    self.sleep(self.idle_seconds)
        return cycles
