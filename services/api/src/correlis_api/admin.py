from __future__ import annotations

import argparse
import getpass
import json
import logging
import signal
import sys
import threading
from dataclasses import asdict, is_dataclass
from datetime import datetime
from enum import StrEnum

from correlis_schema import EntityType, IncidentState, ProvenanceClass, RelationshipType
from correlis_store import (
    ATTACK_SCENE_PROJECTOR_NAME,
    BUILTIN_ATTACK_SCENE_POLICY_NAME,
    BUILTIN_CORRELATION_RULESET_NAME,
    BUILTIN_CORRELATION_RULESET_VERSION,
    CORRELATION_PROJECTOR_NAME,
    DEFAULT_ATTACK_SCENE_POLICY_VERSION,
    AttackSceneProjectionRepository,
    AttackSceneRepository,
    CollectorRepository,
    CorrelationRepository,
    EntityProjectionHandler,
    EntityRepository,
    OperatorRepository,
    OperatorRole,
    OperatorSessionRepository,
    ProjectionRepository,
    ProjectionRunner,
    ProjectionWorker,
    ProjectorConfigurationError,
    ProjectorFailureStatus,
    ProjectorIdentity,
    RelationshipProjectionHandler,
    RelationshipRepository,
    attack_scene_handler_for,
    attack_scene_projector_identity,
    correlation_handler_for,
    correlation_projector_identity,
    create_database_engine,
    create_session_factory,
    entity_projector_identity,
    relationship_projector_identity,
    resolve_attack_scene_policy,
    resolve_correlation_rule_registry,
)
from correlis_store.config import env_or_file


def _jsonable(v):
    if is_dataclass(v):
        return {k: _jsonable(val) for k, val in asdict(v).items() if k != "token"}
    if isinstance(v, datetime):
        return v.isoformat()
    if isinstance(v, StrEnum):
        return str(v)
    if isinstance(v, list):
        return [_jsonable(x) for x in v]
    if isinstance(v, tuple):
        return [_jsonable(x) for x in v]
    if isinstance(v, dict):
        return {k: _jsonable(val) for k, val in v.items()}
    return v


def _session_resources():
    url = env_or_file("CORRELIS_DATABASE_URL")
    if not url:
        raise RuntimeError("CORRELIS_DATABASE_URL is required")
    engine = create_database_engine(url)
    return engine, create_session_factory(engine)


def _dt(v):
    return datetime.fromisoformat(v) if v else None


def _default_granted_by() -> str:
    try:
        user = getpass.getuser()
    except Exception:
        user = "unknown"
    return f"correlis-admin:{user}"[:128]


def _run_worker(sf, args) -> int:
    logging.basicConfig(
        stream=sys.stderr,
        level=getattr(logging, args.log_level),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    log = logging.getLogger("correlis.worker")
    stop = threading.Event()
    previous = {}
    if threading.current_thread() is threading.main_thread():
        for signum in (signal.SIGINT, signal.SIGTERM):
            previous[signum] = signal.signal(signum, lambda *_: stop.set())
    cycles = 0
    try:
        worker = None
        waiting_logged = False
        while worker is None and not stop.is_set():
            try:
                worker = ProjectionWorker.for_attack_scene_versions(
                    sf,
                    args.attack_scene_version,
                    batch_limit=args.limit,
                    idle_seconds=args.idle_seconds,
                )
            except ProjectorConfigurationError as exc:
                if not args.wait_for_configuration:
                    raise
                if not waiting_logged:
                    log.warning("waiting for projector configuration: %s", exc)
                    waiting_logged = True
                stop.wait(max(args.idle_seconds, 0.1))
        if worker is not None:
            log.info("worker started chains=%s limit=%d", args.attack_scene_version, args.limit)
            cycles = worker.run_forever(stop, max_cycles=args.max_cycles)
    finally:
        for signum, handler in previous.items():
            signal.signal(signum, handler)
    print(json.dumps({"cycles": cycles, "stopped": stop.is_set()}, sort_keys=True))
    return 0


def build_parser():
    p = argparse.ArgumentParser(prog="correlis-admin")
    sub = p.add_subparsers(dest="group", required=True)
    c = sub.add_parser("collectors").add_subparsers(dest="cmd", required=True)
    x = c.add_parser("create")
    x.add_argument("--tenant-id", required=True)
    x.add_argument("--name", required=True)
    x.add_argument("--source", required=True)
    x.add_argument("--collector-id")
    x = c.add_parser("list")
    x.add_argument("--tenant-id")
    x.add_argument("--limit", type=int, default=100)
    for n in ("enable", "disable"):
        x = c.add_parser(n)
        x.add_argument("--tenant-id", required=True)
        x.add_argument("--collector-id", required=True)
    cr = sub.add_parser("credentials").add_subparsers(dest="cmd", required=True)
    x = cr.add_parser("issue")
    x.add_argument("--tenant-id", required=True)
    x.add_argument("--collector-id", required=True)
    x.add_argument("--name", required=True)
    x.add_argument("--expires-at")
    x = cr.add_parser("list")
    x.add_argument("--tenant-id", required=True)
    x.add_argument("--collector-id", required=True)
    x = cr.add_parser("revoke")
    x.add_argument("--credential-id", required=True)
    a = sub.add_parser("auth-events").add_subparsers(dest="cmd", required=True)
    x = a.add_parser("list")
    x.add_argument("--tenant-id", required=True)
    x.add_argument("--collector-id")
    x.add_argument("--limit", type=int, default=100)
    op = sub.add_parser("operators").add_subparsers(dest="cmd", required=True)
    x = op.add_parser("create")
    x.add_argument("--display-name", required=True)
    x.add_argument("--operator-id")
    x = op.add_parser("list")
    x.add_argument("--limit", type=int, default=100)
    for n in ("show", "enable", "disable"):
        x = op.add_parser(n)
        x.add_argument("--operator-id", required=True)
    x = op.add_parser("grant")
    x.add_argument("--operator-id", required=True)
    x.add_argument("--tenant-id", required=True)
    x.add_argument("--role", required=True, choices=[role.value for role in OperatorRole])
    x.add_argument("--granted-by")
    x = op.add_parser("revoke-grant")
    x.add_argument("--operator-id", required=True)
    x.add_argument("--tenant-id", required=True)
    x = op.add_parser("grants")
    x.add_argument("--operator-id")
    x.add_argument("--tenant-id")
    x = op.add_parser("link-oidc")
    x.add_argument("--operator-id", required=True)
    x.add_argument("--issuer", required=True)
    x.add_argument("--subject", required=True)
    x.add_argument("--linked-by")
    x = op.add_parser("unlink-oidc")
    x.add_argument("--issuer", required=True)
    x.add_argument("--subject", required=True)
    osx = sub.add_parser("operator-sessions").add_subparsers(dest="cmd", required=True)
    x = osx.add_parser("list")
    x.add_argument("--operator-id", required=True)
    x = osx.add_parser("revoke")
    x.add_argument("--session-id", required=True)
    x = osx.add_parser("revoke-all")
    x.add_argument("--operator-id", required=True)
    oc = sub.add_parser("operator-credentials").add_subparsers(dest="cmd", required=True)
    x = oc.add_parser("issue")
    x.add_argument("--operator-id", required=True)
    x.add_argument("--name", required=True)
    x.add_argument("--expires-at")
    x = oc.add_parser("list")
    x.add_argument("--operator-id", required=True)
    x = oc.add_parser("revoke")
    x.add_argument("--credential-id", required=True)
    oa = sub.add_parser("operator-auth-events").add_subparsers(dest="cmd", required=True)
    x = oa.add_parser("list")
    x.add_argument("--operator-id")
    x.add_argument("--tenant-id")
    x.add_argument("--limit", type=int, default=100)
    wk = sub.add_parser("worker").add_subparsers(dest="cmd", required=True)
    x = wk.add_parser("run")
    x.add_argument(
        "--attack-scene-version",
        action="append",
        required=True,
        help="Attack Scene projection version whose projector chain to run; repeatable.",
    )
    x.add_argument("--limit", type=int, default=100, help="Batch size per projector per cycle.")
    x.add_argument("--idle-seconds", type=float, default=2.0)
    x.add_argument("--max-cycles", type=int, help="Stop after this many cycles (default: run).")
    x.add_argument("--log-level", default="INFO", choices=["DEBUG", "INFO", "WARNING", "ERROR"])
    x.add_argument(
        "--wait-for-configuration",
        action="store_true",
        help="Wait for the Attack Scene projection to be registered instead of exiting.",
    )
    pr = sub.add_parser("projectors").add_subparsers(dest="cmd", required=True)
    x = pr.add_parser("register")
    x.add_argument("--name", required=True)
    x.add_argument("--version", required=True)
    x = pr.add_parser("list")
    x.add_argument("--limit", type=int, default=100)
    for n in ("show", "pause", "resume"):
        x = pr.add_parser(n)
        x.add_argument("--name", required=True)
        x.add_argument("--version", required=True)
    pf = sub.add_parser("projection-failures").add_subparsers(dest="cmd", required=True)
    x = pf.add_parser("list")
    x.add_argument("--name", required=True)
    x.add_argument("--version", required=True)
    x.add_argument("--status", choices=["active", "resolved", "all"], default="active")
    x.add_argument("--limit", type=int, default=100)
    cp = sub.add_parser("correlation-projection").add_subparsers(dest="cmd", required=True)
    x = cp.add_parser("register")
    x.add_argument("--version", required=True)
    x.add_argument("--relationship-projection-version", required=True)
    x.add_argument("--ruleset-name", default=BUILTIN_CORRELATION_RULESET_NAME)
    x.add_argument("--ruleset-version", default=BUILTIN_CORRELATION_RULESET_VERSION)
    x = cp.add_parser("show")
    x.add_argument("--version", required=True)
    x = cp.add_parser("rules")
    x.add_argument("--version", required=True)
    x = cp.add_parser("run")
    x.add_argument("--version", required=True)
    x.add_argument("--limit", type=int, default=100)
    x.add_argument("--retry-failed", action="store_true")
    asp = sub.add_parser("attack-scene-projection").add_subparsers(dest="cmd", required=True)
    x = asp.add_parser("register")
    x.add_argument("--version", required=True)
    x.add_argument("--entity-projection-version", required=True)
    x.add_argument("--relationship-projection-version", required=True)
    x.add_argument("--correlation-projection-version", required=True)
    x.add_argument("--policy-name", default=BUILTIN_ATTACK_SCENE_POLICY_NAME)
    x.add_argument("--policy-version", default=DEFAULT_ATTACK_SCENE_POLICY_VERSION)
    for command in ("show", "policy"):
        x = asp.add_parser(command)
        x.add_argument("--version", required=True)
    x = asp.add_parser("run")
    x.add_argument("--version", required=True)
    x.add_argument("--limit", type=int, default=100)
    x.add_argument("--retry-failed", action="store_true")
    rp = sub.add_parser("relationship-projection").add_subparsers(dest="cmd", required=True)
    x = rp.add_parser("register")
    x.add_argument("--version", required=True)
    x = rp.add_parser("run")
    x.add_argument("--version", required=True)
    x.add_argument("--limit", type=int, default=100)
    x.add_argument("--retry-failed", action="store_true")
    x = rp.add_parser("show")
    x.add_argument("--version", required=True)
    ep = sub.add_parser("entity-projection").add_subparsers(dest="cmd", required=True)
    x = ep.add_parser("register")
    x.add_argument("--version", required=True)
    x = ep.add_parser("run")
    x.add_argument("--version", required=True)
    x.add_argument("--limit", type=int, default=100)
    x.add_argument("--retry-failed", action="store_true")
    x = ep.add_parser("show")
    x.add_argument("--version", required=True)
    ents = sub.add_parser("entities").add_subparsers(dest="cmd", required=True)
    x = ents.add_parser("list")
    x.add_argument("--projection-version", required=True)
    x.add_argument("--tenant-id", required=True)
    x.add_argument("--entity-type")
    x.add_argument("--after-entity-id")
    x.add_argument("--limit", type=int, default=100)
    x = ents.add_parser("show")
    x.add_argument("--projection-version", required=True)
    x.add_argument("--tenant-id", required=True)
    x.add_argument("--entity-id", required=True)
    x = ents.add_parser("lineage")
    x.add_argument("--projection-version", required=True)
    x.add_argument("--tenant-id", required=True)
    x.add_argument("--entity-id", required=True)
    x.add_argument("--observation-limit", type=int, default=100)
    x.add_argument("--evidence-limit", type=int, default=100)
    x.add_argument("--identity-claim-limit", type=int, default=100)
    rels = sub.add_parser("relationships").add_subparsers(dest="cmd", required=True)
    x = rels.add_parser("list")
    x.add_argument("--projection-version", required=True)
    x.add_argument("--tenant-id", required=True)
    x.add_argument("--relationship-type")
    x.add_argument("--provenance", choices=["observed", "deterministic"])
    x.add_argument("--rule-id")
    x.add_argument("--source-entity-id")
    x.add_argument("--target-entity-id")
    x.add_argument("--after-relationship-id")
    x.add_argument("--limit", type=int, default=100)
    x = rels.add_parser("show")
    x.add_argument("--projection-version", required=True)
    x.add_argument("--tenant-id", required=True)
    x.add_argument("--relationship-id", required=True)
    x = rels.add_parser("lineage")
    x.add_argument("--projection-version", required=True)
    x.add_argument("--tenant-id", required=True)
    x.add_argument("--relationship-id", required=True)
    x.add_argument("--observation-limit", type=int, default=100)
    x.add_argument("--evidence-limit", type=int, default=100)
    scenes = sub.add_parser("attack-scenes").add_subparsers(dest="cmd", required=True)
    x = scenes.add_parser("list")
    x.add_argument("--projection-version", required=True)
    x.add_argument("--tenant-id", required=True)
    x.add_argument("--state", choices=[state.value for state in IncidentState])
    x.add_argument("--after-scene-id")
    x.add_argument("--limit", type=int, default=100)
    for command in ("show", "lineage"):
        x = scenes.add_parser(command)
        x.add_argument("--projection-version", required=True)
        x.add_argument("--tenant-id", required=True)
        x.add_argument("--scene-id", required=True)
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    engine = None
    try:
        engine, sf = _session_resources()
        r = CollectorRepository(sf)
        projections = ProjectionRepository(sf)
        entities = EntityRepository(sf)
        relationships = RelationshipRepository(sf)
        correlations = CorrelationRepository(sf)
        attack_scene_projections = AttackSceneProjectionRepository(sf)
        attack_scenes = AttackSceneRepository(sf)
        operators = OperatorRepository(sf)
        if args.group == "collectors" and args.cmd == "create":
            out = r.create_collector(
                tenant_id=args.tenant_id,
                name=args.name,
                source=args.source,
                collector_id=args.collector_id,
            )
        elif args.group == "collectors" and args.cmd == "list":
            out = r.list_collectors(tenant_id=args.tenant_id, limit=args.limit)
        elif args.group == "collectors" and args.cmd == "enable":
            out = r.enable_collector(args.tenant_id, args.collector_id)
        elif args.group == "collectors" and args.cmd == "disable":
            out = r.disable_collector(args.tenant_id, args.collector_id)
        elif args.group == "credentials" and args.cmd == "issue":
            pepper = env_or_file("CORRELIS_CREDENTIAL_PEPPER")
            out = r.issue_credential(
                args.tenant_id,
                args.collector_id,
                name=args.name,
                pepper=pepper,
                expires_at=_dt(args.expires_at),
            )
            print(
                json.dumps(
                    {
                        "credential": _jsonable(out.credential),
                        "token": out.token,
                        "warning": "Store this token now; it cannot be retrieved again.",
                    },
                    sort_keys=True,
                )
            )
            return 0
        elif args.group == "credentials" and args.cmd == "list":
            out = r.list_credentials(args.tenant_id, args.collector_id)
        elif args.group == "credentials" and args.cmd == "revoke":
            out = r.revoke_credential(args.credential_id)
        elif args.group == "auth-events" and args.cmd == "list":
            out = r.list_auth_events(
                tenant_id=args.tenant_id, collector_id=args.collector_id, limit=args.limit
            )
        elif args.group == "operators" and args.cmd == "create":
            out = operators.create_operator(
                display_name=args.display_name, operator_id=args.operator_id
            )
        elif args.group == "operators" and args.cmd == "list":
            out = operators.list_operators(limit=args.limit)
        elif args.group == "operators" and args.cmd == "show":
            operator = operators.get_operator(args.operator_id)
            if operator is None:
                raise RuntimeError("operator not found")
            out = {
                "operator": operator,
                "grants": operators.list_tenant_grants(operator_id=args.operator_id),
                "oidc_identities": OperatorSessionRepository(sf).list_oidc_identities(
                    args.operator_id
                ),
            }
        elif args.group == "operators" and args.cmd == "enable":
            out = operators.enable_operator(args.operator_id)
        elif args.group == "operators" and args.cmd == "disable":
            out = operators.disable_operator(args.operator_id)
        elif args.group == "operators" and args.cmd == "grant":
            out = operators.grant_tenant_role(
                args.operator_id,
                args.tenant_id,
                OperatorRole(args.role),
                granted_by=args.granted_by or _default_granted_by(),
            )
        elif args.group == "operators" and args.cmd == "revoke-grant":
            out = operators.revoke_tenant_grant(args.operator_id, args.tenant_id)
        elif args.group == "operators" and args.cmd == "link-oidc":
            out = OperatorSessionRepository(sf).link_oidc_identity(
                args.operator_id,
                issuer=args.issuer,
                subject=args.subject,
                linked_by=args.linked_by or _default_granted_by(),
            )
        elif args.group == "operators" and args.cmd == "unlink-oidc":
            out = OperatorSessionRepository(sf).unlink_oidc_identity(
                issuer=args.issuer, subject=args.subject
            )
        elif args.group == "operator-sessions" and args.cmd == "list":
            out = OperatorSessionRepository(sf).list_sessions(args.operator_id)
        elif args.group == "operator-sessions" and args.cmd == "revoke":
            out = OperatorSessionRepository(sf).revoke_session(args.session_id)
        elif args.group == "operator-sessions" and args.cmd == "revoke-all":
            out = {
                "revoked": OperatorSessionRepository(sf).revoke_operator_sessions(args.operator_id)
            }
        elif args.group == "operators" and args.cmd == "grants":
            out = operators.list_tenant_grants(
                operator_id=args.operator_id, tenant_id=args.tenant_id
            )
        elif args.group == "operator-credentials" and args.cmd == "issue":
            out = operators.issue_credential(
                args.operator_id,
                name=args.name,
                pepper=env_or_file("CORRELIS_CREDENTIAL_PEPPER"),
                expires_at=_dt(args.expires_at),
            )
            print(
                json.dumps(
                    {
                        "credential": _jsonable(out.credential),
                        "token": out.token,
                        "warning": "Store this token now; it cannot be retrieved again.",
                    },
                    sort_keys=True,
                )
            )
            return 0
        elif args.group == "operator-credentials" and args.cmd == "list":
            out = operators.list_credentials(args.operator_id)
        elif args.group == "operator-credentials" and args.cmd == "revoke":
            out = operators.revoke_credential(args.credential_id)
        elif args.group == "operator-auth-events" and args.cmd == "list":
            out = operators.list_auth_events(
                operator_id=args.operator_id, tenant_id=args.tenant_id, limit=args.limit
            )
        elif args.group == "worker" and args.cmd == "run":
            return _run_worker(sf, args)
        elif args.group == "projectors" and args.cmd == "register":
            if args.name == CORRELATION_PROJECTOR_NAME:
                raise RuntimeError(
                    "correlation-projection is reserved; use correlis-admin "
                    "correlation-projection register"
                )
            if args.name == ATTACK_SCENE_PROJECTOR_NAME:
                raise RuntimeError(
                    "attack-scene-projection is reserved; use correlis-admin "
                    "attack-scene-projection register"
                )
            out = projections.register_projector(ProjectorIdentity(args.name, args.version))
        elif args.group == "projectors" and args.cmd == "list":
            out = projections.list_checkpoints(limit=args.limit)
        elif args.group == "projectors" and args.cmd == "show":
            out = projections.get_checkpoint(ProjectorIdentity(args.name, args.version))
            if out is None:
                raise RuntimeError("projector is not registered")
        elif args.group == "projectors" and args.cmd == "pause":
            out = projections.pause_projector(ProjectorIdentity(args.name, args.version))
        elif args.group == "projectors" and args.cmd == "resume":
            out = projections.resume_projector(ProjectorIdentity(args.name, args.version))
        elif args.group == "projection-failures" and args.cmd == "list":
            status = None if args.status == "all" else ProjectorFailureStatus(args.status)
            out = projections.list_failures(
                ProjectorIdentity(args.name, args.version), status=status, limit=args.limit
            )
        elif args.group == "correlation-projection" and args.cmd == "register":
            config = correlations.register_projection(
                projection_version=args.version,
                relationship_projection_version=args.relationship_projection_version,
                ruleset_name=args.ruleset_name,
                ruleset_version=args.ruleset_version,
            )
            checkpoint = projections.get_checkpoint(correlation_projector_identity(args.version))
            out = {"config": config, "checkpoint": checkpoint}
        elif args.group == "attack-scene-projection" and args.cmd == "register":
            config = attack_scene_projections.register_projection(
                projection_version=args.version,
                entity_projection_version=args.entity_projection_version,
                relationship_projection_version=args.relationship_projection_version,
                correlation_projection_version=args.correlation_projection_version,
                policy_name=args.policy_name,
                policy_version=args.policy_version,
            )
            checkpoint = projections.get_checkpoint(attack_scene_projector_identity(args.version))
            out = {"configuration": config, "checkpoint": checkpoint}
        elif args.group == "attack-scene-projection" and args.cmd == "show":
            config = attack_scene_projections.get_projection_config(args.version)
            if config is None:
                raise RuntimeError("attack scene projection configuration not found")
            checkpoint = projections.get_checkpoint(attack_scene_projector_identity(args.version))
            out = {"configuration": config, "checkpoint": checkpoint}
        elif args.group == "attack-scene-projection" and args.cmd == "policy":
            config = attack_scene_projections.get_projection_config(args.version)
            if config is None:
                raise RuntimeError("attack scene projection configuration not found")
            policy = resolve_attack_scene_policy(config.policy_name, config.policy_version)
            if (
                config.policy_manifest_sha256 != policy.manifest_sha256()
                or config.policy_manifest != policy.manifest
            ):
                raise RuntimeError(
                    "stored attack scene policy manifest does not match built-in catalog"
                )
            out = config.policy_manifest
        elif args.group == "attack-scene-projection" and args.cmd == "run":
            config = attack_scene_projections.get_projection_config(args.version)
            if config is None:
                raise RuntimeError("attack scene projection configuration not found")
            handler = attack_scene_handler_for(config)
            out = ProjectionRunner(sf).run_batch(
                handler.projector_identity,
                handler,
                limit=args.limit,
                retry_failed=args.retry_failed,
            )
            print(json.dumps(_jsonable(out), sort_keys=True))
            return 0 if str(out.outcome) in {"advanced", "caught_up"} else 1
        elif args.group == "correlation-projection" and args.cmd == "show":
            config = correlations.get_projection_config(args.version)
            if config is None:
                raise RuntimeError("correlation projection configuration not found")
            checkpoint = projections.get_checkpoint(correlation_projector_identity(args.version))
            out = {"config": config, "checkpoint": checkpoint}
        elif args.group == "correlation-projection" and args.cmd == "rules":
            config = correlations.get_projection_config(args.version)
            if config is None:
                raise RuntimeError("correlation projection configuration not found")
            rule_registry = resolve_correlation_rule_registry(
                config.ruleset_name, config.ruleset_version
            )
            if (
                config.rule_manifest_sha256 != rule_registry.manifest_sha256()
                or config.rule_manifest != rule_registry.manifest()
            ):
                raise RuntimeError(
                    "stored correlation rule manifest does not match built-in registry"
                )
            out = config.rule_manifest
        elif args.group == "correlation-projection" and args.cmd == "run":
            config = correlations.get_projection_config(args.version)
            if config is None:
                raise RuntimeError("correlation projection configuration not found")
            handler = correlation_handler_for(config)
            out = ProjectionRunner(sf).run_batch(
                handler.projector_identity,
                handler,
                limit=args.limit,
                retry_failed=args.retry_failed,
            )
            print(json.dumps(_jsonable(out), sort_keys=True))
            return 0 if str(out.outcome) in {"advanced", "caught_up"} else 1
        elif args.group == "relationship-projection" and args.cmd == "register":
            out = projections.register_projector(relationship_projector_identity(args.version))
        elif args.group == "relationship-projection" and args.cmd == "show":
            out = projections.get_checkpoint(relationship_projector_identity(args.version))
            if out is None:
                raise RuntimeError("projector is not registered")
        elif args.group == "relationship-projection" and args.cmd == "run":
            handler = RelationshipProjectionHandler(projection_version=args.version)
            out = ProjectionRunner(sf).run_batch(
                handler.projector_identity,
                handler,
                limit=args.limit,
                retry_failed=args.retry_failed,
            )
            print(json.dumps(_jsonable(out), sort_keys=True))
            return 0 if str(out.outcome) in {"advanced", "caught_up"} else 1
        elif args.group == "entity-projection" and args.cmd == "register":
            out = projections.register_projector(entity_projector_identity(args.version))
        elif args.group == "entity-projection" and args.cmd == "show":
            out = projections.get_checkpoint(entity_projector_identity(args.version))
            if out is None:
                raise RuntimeError("projector is not registered")
        elif args.group == "entity-projection" and args.cmd == "run":
            handler = EntityProjectionHandler(projection_version=args.version)
            out = ProjectionRunner(sf).run_batch(
                handler.projector_identity,
                handler,
                limit=args.limit,
                retry_failed=args.retry_failed,
            )
            print(json.dumps(_jsonable(out), sort_keys=True))
            return 0 if str(out.outcome) in {"advanced", "caught_up"} else 1
        elif args.group == "entities" and args.cmd == "list":
            et = EntityType(args.entity_type) if args.entity_type else None
            out = entities.list_entities(
                args.projection_version,
                args.tenant_id,
                entity_type=et,
                after_entity_id=args.after_entity_id,
                limit=args.limit,
            )
        elif args.group == "entities" and args.cmd == "show":
            out = entities.get_entity(args.projection_version, args.tenant_id, args.entity_id)
            if out is None:
                raise RuntimeError("entity not found")
        elif args.group == "entities" and args.cmd == "lineage":
            out = entities.get_lineage(
                args.projection_version,
                args.tenant_id,
                args.entity_id,
                observation_limit=args.observation_limit,
                evidence_limit=args.evidence_limit,
                identity_claim_limit=args.identity_claim_limit,
            )
            if out is None:
                raise RuntimeError("entity not found")
        elif args.group == "relationships" and args.cmd == "list":
            rt = RelationshipType(args.relationship_type) if args.relationship_type else None
            provenance = ProvenanceClass(args.provenance) if args.provenance else None
            out = relationships.list_relationships(
                args.projection_version,
                args.tenant_id,
                relationship_type=rt,
                provenance=provenance,
                rule_id=args.rule_id,
                source_entity_id=args.source_entity_id,
                target_entity_id=args.target_entity_id,
                after_relationship_id=args.after_relationship_id,
                limit=args.limit,
            )
        elif args.group == "relationships" and args.cmd == "show":
            out = relationships.get_relationship(
                args.projection_version, args.tenant_id, args.relationship_id
            )
            if out is None:
                raise RuntimeError("relationship not found")
        elif args.group == "relationships" and args.cmd == "lineage":
            out = relationships.get_lineage(
                args.projection_version,
                args.tenant_id,
                args.relationship_id,
                observation_limit=args.observation_limit,
                evidence_limit=args.evidence_limit,
            )
            if out is None:
                raise RuntimeError("relationship not found")
        elif args.group == "attack-scenes" and args.cmd == "list":
            state = IncidentState(args.state) if args.state else None
            out = attack_scenes.list_scene_page(
                projection_version=args.projection_version,
                tenant_id=args.tenant_id,
                state=state,
                after_scene_id=args.after_scene_id,
                limit=args.limit,
            )
        elif args.group == "attack-scenes" and args.cmd == "show":
            out = attack_scenes.get_scene(
                projection_version=args.projection_version,
                tenant_id=args.tenant_id,
                scene_id=args.scene_id,
            )
            if out is None:
                raise RuntimeError("attack scene not found")
        elif args.group == "attack-scenes" and args.cmd == "lineage":
            out = attack_scenes.get_lineage(
                projection_version=args.projection_version,
                tenant_id=args.tenant_id,
                scene_id=args.scene_id,
            )
            if out is None:
                raise RuntimeError("attack scene not found")
        else:
            raise RuntimeError("unsupported command")
        print(json.dumps(_jsonable(out), sort_keys=True))
        return 0
    except Exception as exc:
        print(str(exc), file=sys.stderr)
        return 1
    finally:
        if engine is not None:
            engine.dispose()


if __name__ == "__main__":
    raise SystemExit(main())
