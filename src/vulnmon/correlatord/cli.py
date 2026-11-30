"""``vulnmon-core``: the core's scheduled entry point (timer / path activation)."""
import argparse
import json
import os
import sqlite3
import sys

from vulnmon.common.spool import SpoolError
from . import config as core_config
from .intake import Intake
from .persistence.sqlite import Store
from .scheduler import Runner
from .service import Core


def build(db, config_path):
    config = core_config.load(config_path)
    store = Store(db)
    core = Core(store, config)
    return config, store, core, Runner(core, Intake(store, core, config), config)


def main(argv=None):
    parser = argparse.ArgumentParser(prog="vulnmon-core")
    parser.add_argument("--db", required=True, help="core state database")
    parser.add_argument("--config", required=True, help="trusted core.toml")
    sub = parser.add_subparsers(dest="command", required=True)
    run = sub.add_parser("run", help="one bounded, priority-aware scheduler invocation")
    run.add_argument("--budget-seconds", type=float)
    run.add_argument("--max-steps", type=int)
    sub.add_parser("enqueue-reconcile", help="queue the daily full reconciliation")
    sub.add_parser("maintain", help="daily spool maintenance: interrupted quarantines, "
                                    "orphan reason records, abandoned archive files")
    args = parser.parse_args(argv)
    os.umask(0o077)
    try:
        return emit(dispatch(args))
    except (OSError, ValueError, RuntimeError, SpoolError, sqlite3.Error) as exc:
        print(f"vulnmon-core: {exc}", file=sys.stderr)
        return 1


def dispatch(args):
    _, store, _, runner = build(args.db, args.config)
    if args.command == "enqueue-reconcile":
        return store.enqueue_reconcile()
    if args.command == "maintain":
        return {name: spool.maintain() for name, spool in runner.intake.spools.items()}
    if args.max_steps is not None and args.max_steps < 1:
        raise ValueError("--max-steps must be positive")
    if args.budget_seconds is not None and not 0 < args.budget_seconds <= 3600:
        raise ValueError("--budget-seconds must be in (0, 3600]")
    return runner.run(args.budget_seconds, args.max_steps)


def emit(result):
    print(json.dumps(result, indent=2, ensure_ascii=True, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
