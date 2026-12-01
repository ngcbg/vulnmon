"""``vulnmon-notify``: the notify worker's scheduled entry point (timer / path unit)."""
import argparse
import json
import os
import sqlite3
import sys

from vulnmon.common.spool import Spool, SpoolError
from . import config as notify_config
from .worker import Notify


def main(argv=None):
    parser = argparse.ArgumentParser(prog="vulnmon-notify")
    parser.add_argument("--config", required=True, help="trusted notify.toml")
    sub = parser.add_subparsers(dest="command", required=True)
    run = sub.add_parser("run", help="one bounded delivery pass")
    run.add_argument("--budget-seconds", type=float)
    run.add_argument("--max-steps", type=int)
    sub.add_parser("init", help="development: create the spools (single UID)")
    args = parser.parse_args(argv)
    os.umask(0o077)
    try:
        config = notify_config.load(args.config)
        if args.command == "init":
            for path in (config.delivery_path, config.receipts_path):
                Spool(path).ensure()
            result = {"spools": [str(config.delivery_path), str(config.receipts_path)]}
        else:
            if args.max_steps is not None and args.max_steps < 1:
                raise ValueError("--max-steps must be positive")
            if args.budget_seconds is not None and not 0 < args.budget_seconds <= 3600:
                raise ValueError("--budget-seconds must be in (0, 3600]")
            result = Notify(config).run(args.budget_seconds, args.max_steps)
    except (OSError, ValueError, RuntimeError, SpoolError, sqlite3.Error) as exc:
        print(f"vulnmon-notify: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2, ensure_ascii=True, default=str))
    # Review 02 §6: distinguish unresolved failures from a clean or idle run.
    return 2 if result.get("errors") else 0


if __name__ == "__main__":
    raise SystemExit(main())
