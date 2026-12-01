"""Real process crashes (review R-08): SIGKILL at protocol points, recover in a new process.

This tests process-crash recovery, not power-loss durability; that is
validated separately on the target VM/storage stack.
"""
import copy
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import unittest

from vulnmon.common.contracts import canonical
from vulnmon.common.spool import Spool, make_manifest
from vulnmon.correlatord import config as core_config
from vulnmon.correlatord.intake import Intake
from vulnmon.correlatord.persistence.sqlite import Store
from vulnmon.correlatord.scheduler import Runner
from vulnmon.correlatord.service import Core

TESTS = Path(__file__).parent
CHILD = TESTS / "crash_child.py"
CONFIG = """
[spools.intelligence]
path = "spool/intelligence"
producers = ["crash-test"]
[spools.inventory]
path = "spool/inventory"
producers = ["crash-test"]
[sources.ubuntu-fixture]
authority = { vendor = "ubuntu", provenance = ["distro_archive"] }
trust = "fixture"
"""


class CrashRecoveryTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        (self.dir / "core.toml").write_text(CONFIG)
        self.config = core_config.load(self.dir / "core.toml")
        self.spools = {name: Spool(c.path) for name, c in self.config.spools.items()}
        for spool in self.spools.values():
            spool.ensure()
        Store(self.dir / "state.db").migrate()
        inventory = json.loads((TESTS / "fixtures" / "inventory.json").read_text())
        base = inventory["components"][0]
        inventory["components"] = [dict(base, component_id=f"c{i}") for i in range(3)]
        self.payloads = {
            core_config.INVENTORY: inventory,
            core_config.INTELLIGENCE: json.loads((TESTS / "fixtures" / "advisory.json").read_text()),
        }
        for spool, payload in self.payloads.items():
            (self.dir / f"{spool}.json").write_text(json.dumps(payload))

    def publish(self, spool):
        self.spools[spool].publish(make_manifest(self.config.spools[spool].kind, "crash-test",
                                                 f"{spool}-1", copy.deepcopy(self.payloads[spool])))

    def child(self, point, action="run"):
        env = dict(os.environ, PYTHONPATH=os.pathsep.join(
            [str(TESTS.parent / "src"), os.environ.get("PYTHONPATH", "")]))
        result = subprocess.run([sys.executable, str(CHILD), str(self.dir), point, action],
                                env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, -signal.SIGKILL,
                         f"child did not reach {point}: {result.stderr[-2000:]}")

    def recover(self):
        """A fresh process-equivalent: new store, intake and runner objects."""
        store = Store(self.dir / "state.db")
        core = Core(store, self.config)
        intake = Intake(store, core, self.config)
        summary = Runner(core, intake, self.config).run(budget_seconds=60)
        self.assertEqual(summary["errors"], [])
        return store

    def assert_converged(self, store, quarantined=None):
        quarantined = quarantined or {}
        with store.unit() as db:
            receipts = [dict(r) for r in db.execute(
                "SELECT spool,message_id,result,raw_sha256 FROM ingestion_receipts ORDER BY id")]
            observations = db.execute("SELECT COUNT(*) FROM observations").fetchone()[0]
            advisories = db.execute("SELECT COUNT(*) FROM advisory_revisions").fetchone()[0]
            jobs = db.execute("SELECT COUNT(*) FROM correlation_jobs").fetchone()[0]
        self.assertEqual(sorted((r["spool"], r["result"]) for r in receipts),
                         [("intelligence", "accepted"), ("inventory", "accepted")])
        self.assertEqual((observations, advisories, jobs), (3, 1, 2))
        self.assertEqual(store.pending_jobs(), {})
        self.assertEqual(len(store.findings(0, 10)), 3)
        for name, spool in self.spools.items():
            stats = spool.stats()
            self.assertEqual((stats.files, stats.claimed, stats.quarantined),
                             (0, 0, quarantined.get(name, 0)), name)
            done = [n for n in os.listdir(Path(spool.root) / "done") if not n.startswith(".")]
            self.assertEqual(len(done), 1, name)
            archived = (Path(spool.root) / "done" / done[0]).read_bytes()
            self.assertEqual(json.loads(archived)["payload"], self.payloads[name])
            # The receipt names the exact accepted bytes, which are the archived bytes.
            (receipt,) = [r for r in receipts if r["spool"] == name]
            self.assertEqual(hashlib.sha256(archived).hexdigest(), receipt["raw_sha256"])
            self.assertEqual(done[0], f"{receipt['message_id']}.{receipt['raw_sha256'][:16]}.json")

    def test_publication_crashes(self):
        for point in ("publish.tmp_synced", "publish.linked", "publish.dir_synced"):
            with self.subTest(point=point):
                self.setUp()
                self.child(point, "publish-advisory")
                self.publish(core_config.INTELLIGENCE)   # the producer retries idempotently
                self.publish(core_config.INVENTORY)
                self.assert_converged(self.recover())

    def test_consumer_crashes(self):
        points = ("claim.renamed", "privatize.written", "privatize.linked",
                  "privatize.claim_unlinked", "stage.committed", "core.committed",
                  "archive.linked", "archive.dir_synced", "archive.claim_unlinked")
        for point in points:
            with self.subTest(point=point):
                self.setUp()
                self.publish(core_config.INTELLIGENCE)
                self.publish(core_config.INVENTORY)
                self.child(point)
                self.assert_converged(self.recover())

    def test_quarantine_crash(self):
        for point in ("quarantine.moved", "quarantine.reason_written"):
            with self.subTest(point=point):
                self.setUp()
                poison = Path(self.spools[core_config.INTELLIGENCE].root) / "new" / "poison.json"
                poison.write_text(canonical(make_manifest(
                    "advisory.revision", "crash-test", "poison",
                    self.payloads[core_config.INTELLIGENCE])).replace('"revision":1', '"revision":1e999'))
                self.publish(core_config.INTELLIGENCE)
                self.publish(core_config.INVENTORY)
                self.child(point)
                store = self.recover()
                self.spools[core_config.INTELLIGENCE].maintain()   # repairs a missing reason
                self.assert_converged(store, quarantined={core_config.INTELLIGENCE: 1})
                quarantine = Path(self.spools[core_config.INTELLIGENCE].root) / "quarantine"
                self.assertEqual(len(os.listdir(quarantine)), 2)    # entry + reason record


if __name__ == "__main__":
    unittest.main()
