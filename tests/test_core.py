import random
import shutil
import unittest
from unittest import mock

from vulnmon.correlatord import service
from vulnmon.correlatord.config import INTELLIGENCE, INVENTORY
from vulnmon.correlatord.intake import Intake
from vulnmon.correlatord.matchers import Applicability, evaluate
from vulnmon.correlatord.persistence.sqlite import MAX_JOB_ATTEMPTS, StaleBatch

from support import CoreTestCase, advisory, inventory

DPKG = shutil.which("dpkg")


def evaluated(items):
    for item in items:
        item.update(applicability="unknown", reason="test", priority=None, policy_version="test")
    return items


class TargetedJobTests(CoreTestCase):
    def pending_job(self, kind):
        return [j for j in self.jobs() if j["kind"] == kind and j["status"] == "pending"]

    def accept(self):
        """Intake only: drain the spools without running correlation jobs."""
        for spool, step in ((INVENTORY, self.intake.step_inventory),
                            (INTELLIGENCE, self.intake.step_intelligence)):
            while (entry := self.intake.oldest(spool)) is not None:
                step(entry)

    def test_advisory_job_covers_only_its_package(self):
        self.publish_inventory(inventory(components=[
            {"source_package": "example-runtime"}, {"source_package": "other"},
            {"source_package": "example-runtime"}]))
        self.drain()
        self.publish_advisory(advisory())
        self.accept()
        (job,) = self.pending_job("advisory")
        result = self.core.drain_job(job["id"])
        self.assertEqual((result["evaluated"], result["written"]), (2, 2))
        self.assertEqual(len(self.store.findings(0, 10)), 2)

    def test_generation_job_covers_only_its_generation(self):
        self.publish_advisory(advisory())
        self.publish_inventory(inventory(1, components=[None, None]))
        self.publish_inventory(inventory(1, producer="other-producer", components=[None]))
        self.drain()
        self.publish_inventory(inventory(2, components=[None, None, None]))
        self.accept()
        (job,) = self.pending_job("generation")
        self.assertEqual(self.core.drain_job(job["id"])["written"], 3)

    def test_stale_item_is_reread_by_the_same_job(self):
        self.publish_inventory(inventory(components=[None, None]))
        self.publish_advisory(advisory())
        self.accept()
        (job,) = self.pending_job("generation")
        token, items = self.store.next_job_batch(job["id"], 10)
        self.publish_advisory(advisory(revision=2, impact="denial_of_service"))
        self.accept()
        result = self.store.commit_job_batch(token, evaluated(items))
        self.assertEqual((result["written"], result["stale_items"], result["done"]), (0, 2, False))
        self.assertEqual(self.store.findings(0, 10), [])
        # The job re-reads both items with the new advisory head.
        token, items = self.store.next_job_batch(job["id"], 10)
        self.assertEqual(len(items), 2)
        self.assertEqual(self.store.commit_job_batch(token, evaluated(items))["written"], 2)

    def test_partial_batch_commits_prefix_before_stale_item(self):
        self.publish_inventory(inventory(components=[
            {"source_package": "a"}, {"source_package": "b"}]))
        self.publish_advisory(advisory(package="a", advisory_id="A"))
        self.publish_advisory(advisory(package="b", advisory_id="B", vulnerability_id="V-B"))
        self.accept()
        (job,) = self.pending_job("generation")
        token, items = self.store.next_job_batch(job["id"], 10)
        self.publish_advisory(advisory(package="b", advisory_id="B", vulnerability_id="V-B",
                                       revision=2, impact="x"))
        self.accept()
        result = self.store.commit_job_batch(token, evaluated(items))
        self.assertEqual((result["written"], result["stale_items"]), (1, 1))
        token, items = self.store.next_job_batch(job["id"], 10)
        self.assertEqual([i["component"]["source_package"] for i in items], ["b"])

    def test_unrelated_input_does_not_discard_batch(self):
        self.publish_inventory(inventory(components=[None, None]))
        self.publish_advisory(advisory())
        self.accept()
        (job,) = self.pending_job("generation")
        token, items = self.store.next_job_batch(job["id"], 10)
        # Bulk inventory for another scope and an advisory for another package.
        self.publish_inventory(inventory(1, scope="elsewhere", components=[None] * 5))
        self.publish_advisory(advisory(package="unrelated", advisory_id="U"))
        self.accept()
        result = self.store.commit_job_batch(token, evaluated(items))
        self.assertEqual((result["written"], result["stale_items"], result["done"]), (2, 0, True))

    def test_concurrent_batch_commits_once(self):
        self.publish_inventory(inventory(components=[None, None]))
        self.publish_advisory(advisory())
        self.accept()
        (job,) = self.pending_job("generation")
        first = self.store.next_job_batch(job["id"], 10)
        second = self.store.next_job_batch(job["id"], 10)
        self.store.commit_job_batch(first[0], evaluated(first[1]))
        with self.assertRaises(StaleBatch):
            self.store.commit_job_batch(second[0], evaluated(second[1]))
        self.assertEqual(self.query("SELECT COUNT(*) AS n FROM decisions")[0]["n"], 2)

    def test_unstarted_advisory_jobs_coalesce(self):
        self.publish_advisory(advisory(), message_id="a1")
        self.publish_advisory(advisory(revision=2, impact="x"), message_id="a2")
        self.publish_advisory(advisory(advisory_id="other-source-id"), message_id="a3")
        self.accept()
        self.assertEqual(len(self.pending_job("advisory")), 1)
        details = [r["detail"] for r in self.query("SELECT detail FROM ingestion_receipts")]
        self.assertEqual(sum('"coalesced":true' in d for d in details), 2)

    def test_replaced_generation_job_superseded(self):
        self.publish_inventory(inventory(1))
        self.publish_inventory(inventory(2))
        self.accept()
        self.assertEqual([(j["target"], j["status"]) for j in self.jobs()],
                         [('{"generation_id":1}', "superseded"),
                          ('{"generation_id":2}', "pending")])

    def test_reconcile_enqueue_is_idempotent(self):
        first = self.store.enqueue_reconcile()
        self.assertEqual(self.store.enqueue_reconcile(), dict(first, created=False))
        self.assertEqual(self.store.pending_jobs()["bulk"]["kind"], "reconcile")

    def test_failing_evaluation_fails_job_visibly(self):
        self.publish_inventory(inventory())
        self.publish_advisory(advisory())
        self.accept()
        with mock.patch.object(service, "reconcile", side_effect=RuntimeError("matcher bug")):
            result = self.runner().run(budget_seconds=60, max_steps=50)
        # Both the generation and the advisory job evaluate the pair and fail.
        self.assertEqual(len(result["errors"]), 2 * MAX_JOB_ATTEMPTS)
        self.assertEqual(self.store.status()["failed_jobs"], 2)
        alerts = self.query("SELECT category,reason FROM alerts")
        self.assertEqual(alerts[0]["category"], "job")
        self.assertIn("matcher bug", alerts[0]["reason"])


class InterleavingTests(CoreTestCase):
    scheduler = {"batch_size": 1}   # smallest batches maximize interleaving points

    def test_random_interleavings_converge_to_current_decisions(self):
        """Invariant (design note §5.3): when drained, every active pair is current."""
        for seed in range(12):
            with self.subTest(seed=seed):
                self.setUp()
                self._interleave(random.Random(seed))

    def _interleave(self, rng):
        packages = ["p0", "p1", "p2"]
        revisions = {}
        other = Intake(self.store, self.core, self.config, spools=self.spools)
        busy = []

        def publish_random():
            if rng.random() < 0.5:
                pkg = rng.choice(packages)
                revisions[pkg] = revisions.get(pkg, 0) + 1
                self.publish_advisory(advisory(package=pkg, advisory_id=f"A-{pkg}",
                                               vulnerability_id=f"V-{pkg}",
                                               revision=revisions[pkg],
                                               impact=f"i{revisions[pkg]}"))
            else:
                revisions["inv"] = revisions.get("inv", 0) + 1
                count = rng.randint(1, 4)
                self.publish_inventory(inventory(revisions["inv"], components=[
                    {"source_package": rng.choice(packages)} for _ in range(count)]))

        def interleave():
            # Between any two units: sometimes publish input and let another runner accept it.
            if busy or rng.random() > 0.3:
                return
            busy.append(1)
            try:
                publish_random()
                for spool, step in ((INVENTORY, other.step_inventory),
                                    (INTELLIGENCE, other.step_intelligence)):
                    while (entry := other.oldest(spool)) is not None:
                        step(entry)
            finally:
                busy.pop()

        for _ in range(4):
            publish_random()
        self.store.after_unit = interleave
        for _ in range(60):
            self.runner().run(budget_seconds=60, max_steps=1)
        self.store.after_unit = None
        self.drain()
        self.assertEqual(self.store.pending_jobs(), {})
        pairs = self.query(
            """SELECT COUNT(*) AS n FROM (SELECT DISTINCT o.id, r.vulnerability_id
               FROM observations o JOIN active_generations g ON o.generation_id=g.generation_id
               JOIN advisory_revisions r ON r.ecosystem=o.ecosystem AND r.package=o.package
               JOIN advisory_heads h ON h.revision_id=r.id)""")[0]["n"]
        findings = [f for f in self.store.findings(0, 500)
                    if f["observation_id"] in {r["id"] for r in self.query(
                        """SELECT o.id FROM observations o JOIN active_generations g
                           ON o.generation_id=g.generation_id""")}]
        self.assertEqual(len(findings), pairs)
        self.assertEqual([f for f in findings if f["stale"]], [])


class ApplicabilityTests(CoreTestCase):
    def test_unknown_origin(self):
        component = dict(inventory()["components"][0], origin="custom")
        self.assertEqual(evaluate(component, advisory(), self.config.sources).applicability,
                         Applicability.UNKNOWN)

    def test_unlisted_source_is_never_authoritative(self):
        """Step 6 §9: trust comes from [sources], not from a hard-coded name."""
        component = inventory()["components"][0]
        match = evaluate(component, advisory(source="other-feed"), self.config.sources)
        self.assertEqual(match.applicability, Applicability.UNKNOWN)
        self.assertIn("not trusted", match.reason)
        self.assertEqual(evaluate(component, advisory(), {}).applicability,
                         Applicability.UNKNOWN)
        # And an untrusted source cannot raise P0, even for an edge RCE.
        from vulnmon.correlatord import policy
        self.assertIsNone(policy.priority(component, match, [advisory(source="other-feed",
                                                                        known_exploited=True)],
                                          self.config.sources))

    @unittest.skipUnless(DPKG, "Ubuntu dpkg required")
    def test_decision_records_comparator_and_trust(self):
        self.publish_inventory(inventory(1))
        self.publish_advisory(advisory())
        self.drain()
        evidence = self.store.findings(0, 10)[0]["evidence"]
        import json
        evidence = json.loads(evidence)
        self.assertIn(evidence["comparator"], ("apt_pkg", "dpkg"))
        self.assertEqual(evidence["trust"], {"ubuntu-fixture": "fixture"})
        self.assertEqual(len(evidence["revisions"]), 1)

    @unittest.skipUnless(DPKG, "Ubuntu dpkg required")
    def test_affected_fixed_and_rollback(self):
        self.publish_inventory(inventory(1))
        self.publish_advisory(advisory())
        self.drain()
        finding = self.store.findings(0, 10)[0]
        self.assertEqual((finding["applicability"], finding["priority"]), ("affected", "P0"))
        self.assertEqual(len(self.store.events(0, 10)), 1)
        self.store.enqueue_reconcile()
        self.drain()
        self.assertEqual(len(self.store.events(0, 10)), 1)
        for revision, version, expected in [
            (2, "1:1.0-1ubuntu2", "fixed"), (3, "1:1.0-1ubuntu1", "affected")
        ]:
            self.publish_inventory(inventory(revision, version=version))
            self.runner().run(budget_seconds=60, max_steps=3)  # accept only, no job yet
            self.assertEqual(self.store.findings(0, 10)[0]["stale"], 1)
            self.drain()
            current = self.store.findings(0, 10)[0]
            self.assertEqual(current["id"], finding["id"])
            self.assertEqual(current["applicability"], expected)
            self.assertEqual(current["stale"], 0)
        self.assertEqual(len(self.store.events(0, 10)), 3)

    @unittest.skipUnless(DPKG, "Ubuntu dpkg required")
    def test_atomic_outbox(self):
        self.publish_inventory(inventory(1))
        self.publish_advisory(advisory())
        with self.store.unit() as db:
            db.execute("""CREATE TRIGGER fail_outbox BEFORE INSERT ON outbox
                          BEGIN SELECT RAISE(ABORT,'injected failure'); END""")
        # intake (4 steps), empty advisory job, then the failing generation job.
        result = self.runner().run(budget_seconds=60, max_steps=6)
        self.assertTrue(any("injected failure" in e for e in result["errors"]))
        self.assertEqual(self.store.findings(0, 10), [])
        self.assertEqual(self.store.events(0, 10), [])
        with self.store.unit() as db:
            db.execute("DROP TRIGGER fail_outbox")
        self.drain()
        self.assertEqual(len(self.store.events(0, 10)), 1)

    @unittest.skipUnless(DPKG, "Ubuntu dpkg required")
    def test_conflicting_evidence(self):
        self.publish_inventory(inventory(1))
        self.publish_advisory(advisory())
        self.publish_advisory(advisory(advisory_id="other", status="not_affected",
                                       fixed_version=None))
        self.drain()
        self.assertEqual(self.store.findings(0, 10)[0]["applicability"], "unknown")


if __name__ == "__main__":
    unittest.main()
