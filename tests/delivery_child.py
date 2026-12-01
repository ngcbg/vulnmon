"""Child process for tests/test_delivery_crash.py: SIGKILLs itself at a named point.

Usage: delivery_child.py WORKDIR POINT core|notify
"""
import os
from pathlib import Path
import signal
import sys

from vulnmon.common.spool import Spool
from vulnmon.correlatord import config as core_config
from vulnmon.correlatord.intake import Intake
from vulnmon.correlatord.persistence.sqlite import Store
from vulnmon.correlatord.scheduler import Runner
from vulnmon.correlatord.service import Core
from vulnmon.notifyd import config as notify_config
from vulnmon.notifyd import journal as journal_module
from vulnmon.notifyd import providers
from vulnmon.notifyd.worker import Notify


def die():
    os.kill(os.getpid(), signal.SIGKILL)


def after(obj, name):
    real = getattr(obj, name)

    def wrapper(*args, **kw):
        result = real(*args, **kw)
        die()
        return result
    setattr(obj, name, wrapper)


def main(workdir, point, role):
    workdir = Path(workdir)

    def hook(name):
        if name == point:
            die()
    if role == "core":
        config = core_config.load(workdir / "core.toml")
        store = Store(workdir / "state.db")
        if point == "export.begun":
            after(store, "begin_export")
        if point == "export.marked":
            after(store, "export_published")
        core = Core(store, config, delivery_spool=Spool(config.delivery.path, fault=hook))
        Runner(core, Intake(store, core, config), config).run(budget_seconds=60)
        return
    config = notify_config.load(workdir / "notify.toml")
    if point == "notify.calling":   # the provider received the call, then we died
        real_send = providers.FakeProvider.send

        def send_then_die(self, envelope):
            real_send(self, envelope)
            die()
        providers.FakeProvider.send = send_then_die
    if point == "notify.recorded":
        after(journal_module.Journal, "record")
    Notify(config, delivery_spool=Spool(config.delivery_path, fault=hook),
           receipt_spool=Spool(config.receipts_path, fault=hook)).run(budget_seconds=60)


if __name__ == "__main__":
    main(*sys.argv[1:])
