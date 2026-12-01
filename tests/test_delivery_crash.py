"""Step 5 delivery path under real SIGKILL (design note §11).

Export: after unit A, inside publication, after unit B. Notify: during the
provider call, after journaling the result, after publishing the receipt,
after archiving the envelope. Recovery runs in fresh in-process objects.
"""
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import unittest

from vulnmon.common.spool import Spool, make_manifest
from vulnmon.correlatord import config as core_config
from vulnmon.correlatord.intake import Intake
from vulnmon.correlatord.persistence.sqlite import Store
from vulnmon.correlatord.scheduler import Runner
from vulnmon.correlatord.service import Core
from vulnmon.notifyd import config as notify_config
from vulnmon.notifyd.worker import Notify

TESTS = Path(__file__).parent
CHILD = TESTS / "delivery_child.py"
CORE = """
[spools.intelligence]
path = "spool/intelligence"
producers = ["crash-test"]
[spools.inventory]
path = "spool/inventory"
producers = ["crash-test"]
[spools.receipts]
path = "spool/receipts"
producers = ["notify"]
[delivery]
path = "spool/delivery"
routes = { P0 = ["page"] }
[sources.ubuntu-fixture]
authority = { vendor = "ubuntu", provenance = ["distro_archive"] }
trust = "fixture"
"""
NOTIFY = """
[delivery]
path = "spool/delivery"
producers = ["core"]
[receipts]
path = "spool/receipts"
[journal]
path = "notify/journal.db"
[channels.page]
provider = "fake"
calls_log = "calls.log"
"""


class DeliveryCrashTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        (self.dir / "core.toml").write_text(CORE)
        (self.dir / "notify.toml").write_text(NOTIFY)
        self.config = core_config.load(self.dir / "core.toml")
        self.notify_config = notify_config.load(self.dir / "notify.toml")
        for path in [c.path for c in self.config.spools.values()] + [self.config.delivery.path]:
            Spool(path).ensure()
        self.store = Store(self.dir / "state.db")
        self.store.migrate()
        for spool, fixture in ((core_config.INVENTORY, "inventory.json"),
                               (core_config.INTELLIGENCE, "advisory.json")):
            payload = json.loads((TESTS / "fixtures" / fixture).read_text())
            Spool(self.config.spools[spool].path).publish(make_manifest(
                self.config.spools[spool].kind, "crash-test", f"{spool}-1", payload))

    def child(self, point, role):
        env = dict(os.environ, PYTHONPATH=os.pathsep.join(
            [str(TESTS.parent / "src"), os.environ.get("PYTHONPATH", "")]))
        result = subprocess.run([sys.executable, str(CHILD), str(self.dir), point, role],
                                env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, -signal.SIGKILL,
                         f"child did not reach {point}: {result.stderr[-2000:]}")

    def core_run(self):
        core = Core(self.store, self.config)
        summary = Runner(core, Intake(self.store, core, self.config), self.config).run(
            budget_seconds=60)
        self.assertEqual(summary["errors"], [])

    def notify_run(self):
        summary = Notify(self.notify_config).run(budget_seconds=60)
        self.assertEqual(summary["errors"], [])
        return summary

    def sends(self):
        log = self.dir / "calls.log"
        lines = log.read_text().splitlines() if log.exists() else []
        return [line for line in lines if line.startswith("send")]

    def state(self):
        with self.store.unit() as db:
            return ([r["status"] for r in db.execute("SELECT status FROM deliveries")],
                    [r["status"] for r in db.execute(
                        "SELECT status FROM delivery_attempts ORDER BY id")])

    def archived(self, path):
        return [n for n in os.listdir(Path(path) / "done") if not n.startswith(".")]

    def test_core_export_crashes(self):
        for point in ("export.begun", "publish.tmp_synced", "publish.linked",
                      "publish.dir_synced", "export.marked"):
            with self.subTest(point=point):
                self.setUp()
                self.child(point, "core")
                self.core_run()            # recovery re-publishes the stored envelope
                self.notify_run()
                self.core_run()
                self.assertEqual(self.state(), (["delivered"], ["delivered"]))
                self.assertEqual(len(self.sends()), 1)
                self.assertEqual(len(self.archived(self.config.delivery.path)), 1)

    def test_notify_crash_during_provider_call_is_ambiguous(self):
        self.core_run()
        self.child("notify.calling", "notify")
        summary = self.notify_run()
        self.assertEqual(summary["ambiguous_after_crash"], 1)
        self.assertEqual(len(self.sends()), 1)      # never repeated by notify itself
        self.core_run()
        self.assertEqual(self.state(), (["retry"], ["ambiguous"]))

    def test_notify_crashes_after_the_call(self):
        for point in ("notify.recorded", "publish.dir_synced", "archive.linked",
                      "archive.claim_unlinked"):
            with self.subTest(point=point):
                self.setUp()
                self.core_run()
                self.child(point, "notify")
                self.notify_run()
                self.core_run()
                self.assertEqual(self.state(), (["delivered"], ["delivered"]))
                self.assertEqual(len(self.sends()), 1)
                self.assertEqual(len(self.archived(self.config.spools["receipts"].path)), 1)


if __name__ == "__main__":
    unittest.main()
