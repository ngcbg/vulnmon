"""``vulnmon-core``: the core's scheduled entry point (timer / path activation)."""
import argparse
import json
import os
import sqlite3
import sys

from vulnmon.common.spool import Spool, SpoolError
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
    init = sub.add_parser("init", help="migrate the database")
    init.add_argument("--create-spools", action="store_true",
                      help="development only (single UID): also create the spools and the "
                           "report directory; deployment sets their owners per protocol.md")
    run = sub.add_parser("run", help="one bounded, priority-aware scheduler invocation")
    run.add_argument("--budget-seconds", type=float)
    run.add_argument("--max-steps", type=int)
    sub.add_parser("enqueue-reconcile", help="queue the daily full reconciliation")
    sub.add_parser("maintain", help="daily spool maintenance: interrupted quarantines, "
                                    "orphan reason records, abandoned archive files")
    sub.add_parser("report", help="export a report snapshot now")
    args = parser.parse_args(argv)
    os.umask(0o077)
    try:
        return emit(dispatch(args))
    except (OSError, ValueError, RuntimeError, SpoolError, sqlite3.Error) as exc:
        print(f"vulnmon-core: {exc}", file=sys.stderr)
        return 1


def dispatch(args):
    if args.command == "init":
        config = core_config.load(args.config)
        result = Store(args.db).migrate()
        if args.create_spools:
            for spool_config in config.spools.values():
                Spool(spool_config.path).ensure()
            if config.delivery is not None:
                Spool(config.delivery.path).ensure()
            if config.reports is not None:
                config.reports.path.mkdir(mode=0o750, parents=True, exist_ok=True)
            result["spools"] = sorted(config.spools) + (["delivery"] if config.delivery else [])
        return result
    config, store, core, runner = build(args.db, args.config)
    if args.command == "report":
        if config.reports is None:
            raise ValueError("no [reports] in config")
        return core.report_step()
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
