"""Local development CLI, not a network service or production management API.

``ingest-*`` publish into the core's spools (the single ingestion path); the
core consumes them in ``run``.
"""
import argparse
import json
import os
import sqlite3
import sys

from vulnmon.common.contracts import digest, load
from vulnmon.common.spool import Spool, SpoolError, make_manifest
from vulnmon.correlatord import config as core_config
from vulnmon.correlatord.cli import build, emit
from vulnmon.correlatord.persistence.sqlite import Store

DEV_PRODUCER = "vulnctl-dev"
INGEST = {"ingest-inventory": core_config.INVENTORY, "ingest-advisory": core_config.INTELLIGENCE}
NEEDS_DB = {"init", "run", "enqueue-reconcile", "status", "findings", "events"}
NEEDS_CONFIG = {"run", *INGEST}


def main(argv=None):
    parser = argparse.ArgumentParser(prog="vulnctl")
    parser.add_argument("--db", help="local development database")
    parser.add_argument("--config", help="core.toml (spools, urgency, scheduler)")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("init", help="migrate the database; with --config also create spools")
    for name in INGEST:
        sub.add_parser(name, help="publish a JSON file into the core spool").add_argument("path")
    run = sub.add_parser("run", help="same as vulnmon-core run")
    run.add_argument("--budget-seconds", type=float)
    run.add_argument("--max-steps", type=int)
    sub.add_parser("enqueue-reconcile")
    sub.add_parser("status")
    for name in ("findings", "events"):
        p = sub.add_parser(name)
        p.add_argument("--after", type=int, default=0)
        p.add_argument("--limit", type=int, default=100)
    args = parser.parse_args(argv)
    os.umask(0o077)
    try:
        if args.command in NEEDS_DB and not args.db:
            raise ValueError(f"{args.command} requires --db")
        if args.command in NEEDS_CONFIG and not args.config:
            raise ValueError(f"{args.command} requires --config")
        if args.command in ("findings", "events") and not (
            args.after >= 0 and 1 <= args.limit <= 500
        ):
            raise ValueError("invalid pagination")
        return emit(dispatch(args))
    except (OSError, ValueError, RuntimeError, SpoolError, sqlite3.Error) as exc:
        print(f"vulnctl: {exc}", file=sys.stderr)
        return 1


def dispatch(args):
    if args.command in INGEST:
        config = core_config.load(args.config)
        spool_config = config.spools.get(INGEST[args.command])
        if spool_config is None:
            raise ValueError(f"no [spools.{INGEST[args.command]}] in config")
        payload = load(args.path)
        manifest = make_manifest(spool_config.kind, DEV_PRODUCER,
                                 f"cli-{digest(payload)[:16]}", payload)
        published = Spool(spool_config.path,
                          max_message_bytes=spool_config.max_message_bytes).publish(manifest)
        return {"spool": spool_config.name, "message_id": published.message_id,
                "duplicate": published.duplicate}
    if args.command == "init":
        result = Store(args.db).migrate()
        if args.config:
            config = core_config.load(args.config)
            for spool_config in config.spools.values():
                Spool(spool_config.path).ensure()
            result["spools"] = sorted(config.spools)
        return result
    if args.command == "run":
        _, _, _, runner = build(args.db, args.config)
        if args.max_steps is not None and args.max_steps < 1:
            raise ValueError("--max-steps must be positive")
        return runner.run(args.budget_seconds, args.max_steps)
    store = Store(args.db)
    if args.command == "enqueue-reconcile":
        return store.enqueue_reconcile()
    if args.command == "findings":
        return store.findings(args.after, args.limit)
    if args.command == "events":
        return store.events(args.after, args.limit)
    result = store.status()
    if args.config:
        config = core_config.load(args.config)
        result["spools"] = {}
        for name, spool_config in config.spools.items():
            stats = Spool(spool_config.path).stats()
            result["spools"][name] = {"pending": stats.files, "bytes": stats.bytes,
                                      "claimed": stats.claimed,
                                      "oldest_age_seconds": stats.oldest_age_seconds,
                                      "quarantined": stats.quarantined,
                                      "quarantine_bytes": stats.quarantine_bytes}
    return result
