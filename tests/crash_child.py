"""Child process for tests/test_crash.py: SIGKILLs itself at a named point.

Usage: crash_child.py WORKDIR POINT [publish-advisory|publish-inventory|run]

The fault hook lives here, in test code only. SIGKILL skips ``finally`` blocks
and buffered cleanup, unlike the exception injection used in the unit tests.
"""
import json
import os
from pathlib import Path
import signal
import sys

from vulnmon.common.spool import Spool, make_manifest
from vulnmon.correlatord import config as core_config
from vulnmon.correlatord.intake import Intake
from vulnmon.correlatord.persistence.sqlite import Store
from vulnmon.correlatord.scheduler import Runner
from vulnmon.correlatord.service import Core


def die():
    os.kill(os.getpid(), signal.SIGKILL)


def main(workdir, point, action):
    workdir = Path(workdir)
    config = core_config.load(workdir / "core.toml")

    def hook(name):
        if name == point:
            die()

    spools = {name: Spool(c.path, fault=hook) for name, c in config.spools.items()}
    if action.startswith("publish-"):
        spool = core_config.INVENTORY if action == "publish-inventory" else core_config.INTELLIGENCE
        payload = json.loads((workdir / f"{spool}.json").read_text())
        spools[spool].publish(make_manifest(config.spools[spool].kind, "crash-test",
                                            f"{spool}-1", payload))
        return
    store = Store(workdir / "state.db")
    if point == "core.committed":
        # Effects and receipt committed; killed before the archive starts.
        for spool in spools.values():
            spool.archive = lambda message: die()
    if point == "stage.committed":
        real = store.stage_batch

        def stage_then_die(*args):
            real(*args)
            die()
        store.stage_batch = stage_then_die
    core = Core(store, config)
    intake = Intake(store, core, config, spools=spools, stage_batch_size=1)
    Runner(core, intake, config).run(budget_seconds=60)


if __name__ == "__main__":
    main(*sys.argv[1:])
