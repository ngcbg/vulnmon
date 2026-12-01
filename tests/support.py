"""Shared fixtures: a migrated store, spools, config and a publish helper."""
import copy
import json
from pathlib import Path
import tempfile
import time
import unittest

from vulnmon.common.contracts import digest
from vulnmon.common.spool import Spool, claim_stem, make_manifest
from vulnmon.correlatord import config as core_config
from vulnmon.correlatord.intake import Intake
from vulnmon.correlatord.persistence.sqlite import Store
from vulnmon.correlatord.scheduler import Runner
from vulnmon.correlatord.service import Core

FIXTURES = Path(__file__).parent / "fixtures"
PRODUCER = "test-producer"


class Clock:
    """Deterministic wall clock for scheduling tests."""
    def __init__(self, start=None):
        # Starts at real time so spool file mtimes and job timestamps are comparable.
        self.now = time.time() if start is None else start

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


def inventory(revision=1, components=None, version=None, **changes):
    snapshot = json.loads((FIXTURES / "inventory.json").read_text())
    snapshot.update({"snapshot_id": f"snapshot-{revision}", "revision": revision, **changes})
    if components is not None:
        base = snapshot["components"][0]
        snapshot["components"] = [dict(base, component_id=f"c{i}", **(components[i] or {}))
                                  for i in range(len(components))]
    if version is not None:
        for component in snapshot["components"]:
            component["version"] = version
    return snapshot


def advisory(**changes):
    item = json.loads((FIXTURES / "advisory.json").read_text())
    item.update(changes)
    return item


class CoreTestCase(unittest.TestCase):
    urgency = {"urgent_sources": [], "crown_jewels": []}
    scheduler = {}
    extra_config = {}      # e.g. {"delivery": {...}, "reports": {...}}
    sources = {"ubuntu-fixture": {"authority": {"vendor": "ubuntu",
                                                "provenance": ["distro_archive"]},
                                  "trust": "fixture"}}

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.clock = Clock()
        self.config = core_config.parse({
            "spools": {name: {"path": f"spool/{name}", "producers": [
                           "notify" if name == core_config.RECEIPTS else PRODUCER]}
                       for name in core_config.SPOOL_KINDS},
            "urgency": copy.deepcopy(self.urgency),
            "scheduler": copy.deepcopy(self.scheduler),
            "sources": copy.deepcopy(self.sources),
            **copy.deepcopy(self.extra_config)}, self.dir)
        self.spools = {}
        for name, spool_config in self.config.spools.items():
            self.spools[name] = Spool(spool_config.path)
            self.spools[name].ensure()
        self.store = Store(self.dir / "state.db", clock=self.clock)
        self.store.migrate()
        if self.config.delivery is not None:
            Spool(self.config.delivery.path).ensure()
        self.core = Core(self.store, self.config)
        self.intake = Intake(self.store, self.core, self.config, spools=self.spools)

    def runner(self, **kw):
        return Runner(self.core, self.intake, self.config, clock=self.clock, **kw)

    def publish(self, spool, payload, message_id=None, producer=PRODUCER):
        kind = core_config.SPOOL_KINDS[spool]
        manifest = make_manifest(kind, producer, message_id or f"m-{digest(payload)[:16]}", payload)
        return self.spools[spool].publish(manifest)

    def publish_inventory(self, snapshot, **kw):
        return self.publish(core_config.INVENTORY, snapshot, **kw)

    def publish_advisory(self, item, **kw):
        return self.publish(core_config.INTELLIGENCE, item, **kw)

    def drain(self, **kw):
        result = self.runner().run(budget_seconds=60, max_steps=kw.pop("max_steps", 10_000))
        self.assertEqual(result["errors"], [])
        return result

    def pending(self, spool):
        """Messages not yet completed: published in new/ or claimed and in flight."""
        names = [e.name for e in self.spools[spool].scan(1000)]
        names += [claim_stem(c.name) + ".json" for c in self.spools[spool].claims()]
        return sorted(names)

    def query(self, sql, *args):
        with self.store.unit() as db:
            return [dict(r) for r in db.execute(sql, args)]

    def jobs(self):
        return self.query("SELECT * FROM correlation_jobs ORDER BY id")
