"""``vulnctl``: local development and read CLI. It never opens the core database.

``ingest-*`` publish into the core's spools (the single ingestion path).
``status``, ``findings``, ``events`` and ``deliveries`` read the latest report
snapshot published by the core (architecture v0.3 §8.2; step 5 design note §8).
Database setup and scheduler runs are ``vulnmon-core`` commands.
"""
import argparse
import json
import os
import sys
import time

from vulnmon.common.contracts import ContractError, digest, load
from vulnmon.common.spool import Spool, SpoolError, make_manifest
from vulnmon.correlatord import config as core_config
from vulnmon.correlatord.persistence._db import parse_iso
from vulnmon.correlatord.report import load_latest

DEV_PRODUCER = "vulnctl-dev"
INGEST = {"ingest-inventory": core_config.INVENTORY, "ingest-advisory": core_config.INTELLIGENCE}
READS = ("status", "findings", "events", "deliveries")


def main(argv=None):
    parser = argparse.ArgumentParser(prog="vulnctl")
    parser.add_argument("--config", help="core.toml (spool locations), for ingest-*")
    parser.add_argument("--reports", help="report directory published by the core")
    sub = parser.add_subparsers(dest="command", required=True)
    for name in INGEST:
        sub.add_parser(name, help="publish a JSON file into the core spool").add_argument("path")
    sub.add_parser("status", help="status from the latest report snapshot")
    for name in READS[1:]:
        p = sub.add_parser(name, help=f"{name} from the latest report snapshot")
        p.add_argument("--after", type=int, default=0)
        p.add_argument("--limit", type=int, default=100)
    args = parser.parse_args(argv)
    os.umask(0o077)
    try:
        if args.command in INGEST and not args.config:
            raise ValueError(f"{args.command} requires --config")
        if args.command in READS and not args.reports:
            raise ValueError(f"{args.command} requires --reports")
        if args.command in READS[1:] and not (args.after >= 0 and 1 <= args.limit <= 500):
            raise ValueError("invalid pagination")
        print(json.dumps(dispatch(args), indent=2, ensure_ascii=True, default=str))
        return 0
    except (OSError, ValueError, RuntimeError, SpoolError, ContractError) as exc:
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
    report = load_latest(args.reports)
    meta = {"generated_at": report["generated_at"],
            "age_seconds": round(time.time() - parse_iso(report["generated_at"]), 3),
            "instance_id": report["instance_id"]}
    if args.command == "status":
        return {"report": meta, **report["status"],
                "findings_truncated": report["findings_truncated"],
                "recent_alerts": report["alerts"][:10]}
    key = {"findings": "findings", "events": "events", "deliveries": "deliveries"}[args.command]
    rows = [r for r in report[key] if r["id"] > args.after][:args.limit]
    return {"report": meta, key: rows}
