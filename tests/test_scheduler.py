from collections import Counter
import itertools
from pathlib import Path
import tempfile
import unittest

from vulnmon.common.spool import make_manifest
from vulnmon.correlatord import config as core_config
from vulnmon.correlatord.config import ConfigError, SchedulerConfig
from vulnmon.correlatord.scheduler import Fairness, choose, record

from support import CoreTestCase, advisory, inventory


def simulate(available, steps, cfg=SchedulerConfig(), tick=1.0):
    """Every class in ``available`` always has work; returns served counts."""
    state, served, now = Fairness(), Counter(), 0.0
    for _ in range(steps):
        waits = {cls: (now - state.last_served.get(cls, 0.0) if cls in available else None)
                 for cls in ("urgent", "normal", "bulk")}
        cls = choose(waits, state, cfg)
        record(state, cls, waits, now)
        served[cls] += 1
        now += tick
    return served


class ChooseTests(unittest.TestCase):
    def test_empty_and_single_class(self):
        cfg = SchedulerConfig()
        self.assertIsNone(choose({"urgent": None, "normal": None, "bulk": None}, Fairness(), cfg))
        for cls in ("urgent", "normal", "bulk"):
            waits = {c: (1.0 if c == cls else None) for c in ("urgent", "normal", "bulk")}
            self.assertEqual(choose(waits, Fairness(), cfg), cls)

    def test_urgent_first(self):
        self.assertEqual(choose({"urgent": 0.0, "normal": 100.0, "bulk": 1000.0},
                                Fairness(), SchedulerConfig()), "urgent")

    def test_ratio_under_sustained_urgent_load(self):
        served = simulate({"urgent", "bulk"}, 90)
        self.assertEqual(served, Counter(urgent=80, bulk=10))
        served = simulate({"urgent", "normal", "bulk"}, 450)
        self.assertEqual(served["urgent"], 400)
        self.assertEqual(served["normal"], 40)
        self.assertEqual(served["bulk"], 10)

    def test_max_wait_bounds_starvation(self):
        cfg = SchedulerConfig(urgent_ratio=1000, normal_ratio=1000,
                              max_wait_normal=30, max_wait_bulk=60)
        state, now, last = Fairness(), 0.0, {"normal": 0.0, "bulk": 0.0}
        gaps = {"normal": 0.0, "bulk": 0.0}
        for _ in range(1000):
            waits = {c: now - state.last_served.get(c, 0.0) for c in ("urgent", "normal", "bulk")}
            cls = choose(waits, state, cfg)
            record(state, cls, waits, now)
            if cls in last:
                gaps[cls] = max(gaps[cls], now - last[cls])
                last[cls] = now
            now += 1.0
        self.assertLessEqual(gaps["normal"], 32)
        self.assertLessEqual(gaps["bulk"], 62)


class RunnerTests(CoreTestCase):
    urgency = {"urgent_sources": ["ubuntu-fixture"], "crown_jewels": []}
    scheduler = {"batch_size": 1}

    def test_urgent_input_served_at_next_step_boundary(self):
        self.publish_inventory(inventory(components=[None] * 6))
        self.publish_advisory(advisory(source="routine", advisory_id="R"))
        self.drain()
        self.store.enqueue_reconcile()
        runner = self.runner()
        state = {"published": False}

        def publish_once():
            # After the first reconcile batch has committed.
            if not state["published"] and runner.trace.count(("bulk", "job")) == 1 \
                    and len(runner.trace) == 1:
                state["published"] = True
                self.publish_advisory(advisory())
        self.store.after_unit = publish_once
        runner.run(budget_seconds=60)
        self.store.after_unit = None
        self.assertTrue(state["published"])
        self.assertEqual(runner.trace[:4], [("bulk", "job"), ("urgent", "intake"),
                                            ("urgent", "job"), ("urgent", "job")])
        self.assertEqual(self.store.pending_jobs(), {})

    def test_class_comes_from_config_only(self):
        # The producer's urgent-reserve flag and payload contents cannot raise the class.
        self.publish_inventory(inventory())
        self.spools[core_config.INTELLIGENCE].publish(
            make_manifest("advisory.revision", "test-producer", "routine",
                          advisory(source="routine", advisory_id="R",
                                   vulnerability_id="ROUTINE-1")),
            urgent=True)
        self.publish_advisory(advisory(), message_id="urgent-source")
        self.drain()
        classes = {j["target"]: j["class"] for j in self.jobs() if j["kind"] == "advisory"}
        self.assertEqual(sorted(classes.values()), ["normal", "urgent"])

    def test_crown_jewel_package_is_urgent(self):
        self.config = core_config.parse({"urgency": {"crown_jewels": [
            {"ecosystem": "deb", "package": "example-runtime"}]}})
        self.core.config = self.config
        self.assertEqual(self.core.classify_advisory(advisory(source="routine")), "urgent")
        self.assertEqual(self.core.classify_advisory(
            advisory(source="routine", package="other")), "normal")
        self.assertEqual(self.core.classify_generation(inventory()), "normal")

    def test_budget_is_checked_between_steps(self):
        self.publish_inventory(inventory(components=[None] * 6))
        ticks = itertools.count()
        runner = self.runner(monotonic=lambda: float(next(ticks)))
        result = runner.run(budget_seconds=3)
        self.assertEqual(result["stop"], "budget")
        self.assertEqual(sum(result["steps"].values()), 2)
        self.assertIn("bulk", result["backlog"])

    def test_lock_contention_stops_run(self):
        self.publish_inventory(inventory())
        other = type(self.store)(self.store.path, lock_timeout=0.05, clock=self.clock)
        self.core.store = other
        runner = self.runner()
        runner.store = other
        self.intake.store = other
        with self.store.unit():
            result = runner.run(budget_seconds=60)
        self.assertEqual(result["stop"], "lock_busy")
        self.assertIsNone(result["backlog"])


class ConfigTests(unittest.TestCase):
    def test_defaults_and_relative_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "core.toml"
            path.write_text('[spools.intelligence]\npath = "spool/intel"\nproducers = ["p"]\n')
            config = core_config.load(path)
            self.assertEqual(config.spools["intelligence"].path, (Path(tmp) / "spool/intel").resolve())
            self.assertEqual(config.spools["intelligence"].kind, "advisory.revision")
            self.assertEqual(config.scheduler, SchedulerConfig())
            self.assertEqual(len(config.sha256), 64)

    def test_example_config_is_valid(self):
        example = Path(__file__).parents[1] / "config" / "core.example.toml"
        config = core_config.load(example)
        self.assertEqual(sorted(config.spools), ["intelligence", "inventory", "receipts"])
        self.assertEqual(config.delivery.routes, {"P0": ("page",), "P1": ("digest",)})
        self.assertEqual(config.reports.keep, 24)

    def test_strict_validation(self):
        bad = [
            {"unknown": {}},
            {"spools": {"commands": {"path": "x", "producers": ["p"]}}},
            {"spools": {"inventory": {"path": "x"}}},
            {"spools": {"inventory": {"path": "x", "producers": "p"}}},
            {"spools": {"inventory": {"path": "x", "producers": ["p"], "owner_uids": [-1]}}},
            {"urgency": {"urgent_sources": [""]}},
            {"urgency": {"crown_jewels": [{"package": "x"}]}},
            {"scheduler": {"batch_size": 0}},
            {"scheduler": {"urgent_ratio": True}},
            {"scheduler": {"max_wait_seconds": {"urgent": 1}}},
        ]
        for data in bad:
            with self.subTest(data=data), self.assertRaises(ConfigError):
                core_config.parse(data)

    def test_invalid_toml(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "core.toml"
            path.write_text("[scheduler\n")
            with self.assertRaises(ConfigError):
                core_config.load(path)
            path.write_bytes(b"\xff")
            with self.assertRaises(ConfigError):
                core_config.load(path)


if __name__ == "__main__":
    unittest.main()
