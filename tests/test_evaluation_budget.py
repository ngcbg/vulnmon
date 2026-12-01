"""Review R-14: a slow evaluation commits prefixes and yields between them."""
from unittest import mock

from support import CoreTestCase, advisory, inventory
from vulnmon.correlatord.matchers import Applicability, Match
from vulnmon.correlatord.scheduler import Runner
from vulnmon.correlatord.service import Core


class SlowClock:
    """Monotonic clock that advances one second per reading: a slow matcher."""
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        self.now += 1.0
        return self.now


class EvaluationBudgetTests(CoreTestCase):
    scheduler = {"evaluation_budget_seconds": 2, "batch_size": 100}

    def setUp(self):
        super().setUp()
        patcher = mock.patch("vulnmon.correlatord.service.reconcile",
                             return_value=Match(Applicability.AFFECTED, "patched"))
        patcher.start()
        self.addCleanup(patcher.stop)
        self.core = Core(self.store, self.config, monotonic=SlowClock())

    def runner(self, **kw):
        return Runner(self.core, self.intake, self.config, clock=self.clock, **kw)

    def test_prefix_commits_never_skip_or_finish_early(self):
        self.publish_inventory(inventory(components=[None] * 10))
        self.publish_advisory(advisory())
        steps = []
        while True:
            result = self.runner().run(budget_seconds=60, max_steps=1)   # restart every step
            steps.append(result)
            if result["stop"] == "idle":
                break
            self.assertLess(len(steps), 200)
        truncated = sum(r["truncated_batches"] for r in steps)
        self.assertGreater(truncated, 0)
        self.assertGreaterEqual(max(r["evaluation_seconds_max"] for r in steps), 2.0)
        findings = self.store.findings(0, 100)
        self.assertEqual(len(findings), 10)                       # nothing skipped
        self.assertEqual(len({f["component_id"] for f in findings}), 10)
        decisions = self.query("SELECT finding_id, job_id, COUNT(*) AS n FROM decisions "
                               "GROUP BY finding_id, job_id HAVING n > 1")
        self.assertEqual(decisions, [])                           # each item once per job
        self.assertTrue(all(j["status"] == "done" for j in self.jobs()))

    def test_truncated_batch_does_not_complete_job(self):
        self.publish_inventory(inventory(components=[None] * 5))
        self.publish_advisory(advisory())
        self.drain(max_steps=5)   # intake, empty advisory job, staging, activation
        job = [j for j in self.jobs() if j["status"] == "pending"][0]
        step = self.core.correlate_step(job["id"], 100)
        self.assertTrue(step["truncated"])
        self.assertFalse(step["done"])
        self.assertEqual([j["status"] for j in self.jobs() if j["id"] == job["id"]], ["pending"])
