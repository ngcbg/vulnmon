import sqlite3
import unittest
from unittest import mock

from vulnmon.common.contracts import canonical
from vulnmon.common.spool import claim_base, claim_stem, make_manifest
from vulnmon.correlatord.config import INTELLIGENCE, INVENTORY
from vulnmon.correlatord.intake import Intake

from support import CoreTestCase, PRODUCER, advisory, inventory


class IntelligenceIntakeTests(CoreTestCase):
    def receipts(self):
        return self.query("SELECT spool,message_id,result FROM ingestion_receipts ORDER BY id")

    def alerts(self):
        return self.query("SELECT category,subject,reason FROM alerts ORDER BY id")

    def test_accept_commits_receipt_and_job_then_acknowledges(self):
        self.publish_advisory(advisory(), message_id="adv-1")
        self.drain()
        self.assertEqual(self.receipts(), [
            {"spool": "intelligence", "message_id": "adv-1", "result": "accepted"}])
        self.assertEqual([(j["kind"], j["class"], j["status"]) for j in self.jobs()],
                         [("advisory", "normal", "done")])
        self.assertEqual(self.pending(INTELLIGENCE), [])

    def test_crash_between_commit_and_ack_replays_as_noop(self):
        self.publish_advisory(advisory(), message_id="adv-1")
        spool = self.spools[INTELLIGENCE]
        real = spool.archive
        with mock.patch.object(spool, "archive", side_effect=OSError("crash before archive")):
            result = self.runner().run(budget_seconds=60, max_steps=1)
        self.assertEqual(len(result["errors"]), 1)
        self.assertEqual(self.pending(INTELLIGENCE), ["adv-1.json"])
        self.assertEqual(len(self.receipts()), 1)
        self.assertEqual(spool.archive, real)
        result = self.drain()
        self.assertEqual(result["intake"], {"intelligence:replayed": 1})
        self.assertEqual(len(self.receipts()), 1)
        self.assertEqual(len(self.jobs()), 1)
        self.assertEqual(self.pending(INTELLIGENCE), [])

    def test_identical_republish_after_ack_is_noop(self):
        self.publish_advisory(advisory(), message_id="adv-1")
        self.drain()
        self.publish_advisory(advisory(), message_id="adv-1")
        self.assertEqual(self.drain()["intake"], {"intelligence:replayed": 1})
        self.assertEqual(len(self.receipts()), 1)

    def test_same_id_different_content_is_quarantined(self):
        self.publish_advisory(advisory(), message_id="adv-1")
        self.drain()
        self.publish_advisory(advisory(revision=2), message_id="adv-1")
        self.assertEqual(self.drain()["intake"], {"intelligence:quarantined": 1})
        self.assertEqual(self.spools[INTELLIGENCE].stats().quarantined, 1)
        self.assertIn("different content", self.alerts()[0]["reason"])
        self.assertEqual(len(self.receipts()), 1)

    def test_invalid_payload_rejected_then_quarantined(self):
        self.publish_advisory(dict(advisory(), extra=1), message_id="bad")
        self.assertEqual(self.drain()["intake"], {"intelligence:rejected": 1})
        self.assertEqual(self.receipts(), [
            {"spool": "intelligence", "message_id": "bad", "result": "rejected"}])
        self.assertEqual(self.spools[INTELLIGENCE].stats().quarantined, 1)
        self.assertEqual(self.jobs(), [])

    def test_crash_between_reject_and_quarantine_completes_on_replay(self):
        self.publish_advisory(dict(advisory(), extra=1), message_id="bad")
        spool = self.spools[INTELLIGENCE]
        with mock.patch.object(spool, "quarantine", side_effect=OSError("crash")):
            self.runner().run(budget_seconds=60, max_steps=1)
        self.assertEqual(self.pending(INTELLIGENCE), ["bad.json"])
        self.assertEqual(self.drain()["intake"], {"intelligence:quarantined": 1})
        self.assertEqual(spool.stats().quarantined, 1)
        self.assertEqual(len(self.receipts()), 1)

    def test_unauthorized_producer_quarantined_without_receipt(self):
        self.publish_advisory(advisory(), message_id="adv-1", producer="intruder")
        self.assertEqual(self.drain()["intake"], {"intelligence:quarantined": 1})
        self.assertEqual(self.receipts(), [])
        self.assertIn("unexpected producer", self.alerts()[0]["reason"])

    def test_transient_failure_leaves_entry_then_skips_for_run(self):
        self.publish_advisory(advisory(), message_id="adv-1")
        with mock.patch.object(self.store, "accept_advisory",
                               side_effect=sqlite3.OperationalError("disk I/O error")):
            result = self.runner().run(budget_seconds=60, max_steps=10)
        self.assertEqual(len(result["errors"]), 3)
        self.assertEqual(result["stop"], "idle")
        self.assertEqual(self.pending(INTELLIGENCE), ["adv-1.json"])
        self.assertIn("skipped after 3", self.alerts()[0]["reason"])
        # A fresh run (new intake state) retries it.
        self.intake = Intake(self.store, self.core, self.config, spools=self.spools)
        self.assertEqual(self.drain()["intake"], {"intelligence:accepted": 1})

    def test_out_of_order_revision_superseded_and_acknowledged(self):
        self.publish_advisory(advisory(revision=2), message_id="adv-2")
        self.drain()
        self.publish_advisory(advisory(revision=1), message_id="adv-1")
        self.assertEqual(self.drain()["intake"], {"intelligence:superseded": 1})
        self.assertEqual(self.receipts()[-1]["result"], "superseded")
        self.assertEqual(self.pending(INTELLIGENCE), [])
        self.assertEqual(self.spools[INTELLIGENCE].stats().quarantined, 0)
        self.assertIn("out-of-order", self.alerts()[0]["reason"])

    def test_poison_json_is_quarantined_not_retried(self):
        """Review R-03 at the consumer: overflowing floats etc. are invalid messages."""
        raw = canonical(make_manifest("advisory.revision", PRODUCER, "poison",
                                      advisory())).replace('"revision":1', '"revision":1e999')
        with open(f"{self.spools[INTELLIGENCE].root}/new/poison.json", "w") as handle:
            handle.write(raw)
        result = self.drain()
        self.assertEqual(result["intake"], {"intelligence:quarantined": 1})
        self.assertIn("non-finite", self.alerts()[0]["reason"])
        self.assertEqual(self.pending(INTELLIGENCE), [])

    def test_claim_window_bounds_in_flight_messages(self):
        for i in range(40):
            self.publish_advisory(advisory(advisory_id=f"A{i}", vulnerability_id=f"V{i}"),
                                  message_id=f"adv-{i:02d}")
        spool = self.spools[INTELLIGENCE]
        first = self.intake.oldest(INTELLIGENCE)
        self.assertEqual(claim_stem(first.name), "adv-00")
        self.assertEqual((len(spool.claims()), len(spool.scan(100))), (32, 8))
        first_run = self.runner().run(budget_seconds=60, max_steps=20)
        self.assertLessEqual(len(spool.claims()), 32)
        accepted = first_run["intake"]["intelligence:accepted"]
        self.assertEqual(accepted + self.drain()["intake"]["intelligence:accepted"], 40)
        self.assertEqual(self.pending(INTELLIGENCE), [])

    def test_identity_changes_rejected(self):
        self.publish_advisory(advisory(), message_id="adv-1")
        self.drain()
        self.publish_advisory(advisory(revision=2, package="other"), message_id="adv-2")
        self.publish_advisory(advisory(revision=3, vulnerability_id="V-X"), message_id="adv-3")
        self.assertEqual(self.drain()["intake"], {"intelligence:rejected": 2})


class InventoryIntakeTests(CoreTestCase):
    def setUp(self):
        super().setUp()
        self.intake.stage_batch_size = 1

    def generations(self):
        return {g["snapshot_id"]: g for g in self.query("SELECT * FROM generations")}

    def test_staging_is_resumable_across_runs(self):
        self.publish_inventory(inventory(components=[None, None, None]), message_id="inv-1")
        self.runner().run(budget_seconds=60, max_steps=2)   # begin + first batch
        self.assertEqual(self.generations()["snapshot-1"]["staged_through"], 1)
        self.assertEqual(self.pending(INVENTORY), ["inv-1.json"])
        # Restart: a new intake has no cache and resumes from the committed position.
        self.intake = Intake(self.store, self.core, self.config, spools=self.spools,
                             stage_batch_size=1)
        result = self.drain()
        self.assertEqual(result["intake"]["inventory:accepted"], 1)
        self.assertEqual(self.query("SELECT COUNT(*) AS n FROM observations")[0]["n"], 3)
        self.assertEqual(self.generations()["snapshot-1"]["status"], "active")
        self.assertEqual(self.pending(INVENTORY), [])

    def test_concurrent_stagers_do_not_duplicate(self):
        self.publish_inventory(inventory(components=[None, None]), message_id="inv-1")
        other = Intake(self.store, self.core, self.config, spools=self.spools, stage_batch_size=1)
        entry = self.intake.oldest(INVENTORY)
        self.intake.step_inventory(entry)
        other.step_inventory(entry)
        self.intake.step_inventory(entry)   # stages row 0
        other.step_inventory(entry)         # loses the race for row 0, learns position 1
        self.assertEqual(other._staging.staged_through, 1)
        other.step_inventory(entry)         # stages row 1
        self.intake.step_inventory(entry)   # loses the race for row 1, learns position 2
        self.assertEqual(self.intake.step_inventory(entry)["outcome"], "accepted")
        self.assertEqual(self.query("SELECT COUNT(*) AS n FROM observations")[0]["n"], 2)

    def test_newer_activation_during_staging_supersedes(self):
        self.publish_inventory(inventory(1), message_id="inv-1")
        self.drain()
        self.publish_inventory(inventory(2, components=[None, None]), message_id="inv-2")
        self.runner().run(budget_seconds=60, max_steps=2)     # inv-2 is staging
        other = Intake(self.store, self.core, self.config, spools=self.spools)
        (claim,) = self.spools[INVENTORY].claims()      # inv-2, in flight
        other.skip.add((INVENTORY, claim_base(claim.name)))
        self.publish_inventory(inventory(3), message_id="inv-3")
        Runner = type(self.runner())
        Runner(self.core, other, self.config, clock=self.clock).run(budget_seconds=60)
        self.drain()
        gens = self.generations()
        self.assertEqual(gens["snapshot-2"]["status"], "superseded")
        self.assertEqual(gens["snapshot-3"]["status"], "active")
        receipts = {r["message_id"]: r["result"] for r in
                    self.query("SELECT message_id,result FROM ingestion_receipts")}
        self.assertEqual(receipts, {"inv-1": "accepted", "inv-2": "superseded", "inv-3": "accepted"})
        self.assertEqual(self.pending(INVENTORY), [])

    def test_incomplete_out_of_order_and_duplicate_snapshots(self):
        self.publish_inventory(inventory(2), message_id="inv-2")
        self.drain()
        self.publish_inventory(inventory(3, complete=False, components=[]), message_id="inv-3")
        self.publish_inventory(inventory(1), message_id="inv-1")
        self.publish_inventory(inventory(2), message_id="inv-2-again")
        self.drain()
        receipts = {r["message_id"]: r["result"] for r in
                    self.query("SELECT message_id,result FROM ingestion_receipts")}
        self.assertEqual(receipts, {"inv-2": "accepted", "inv-3": "accepted",
                                    "inv-1": "superseded", "inv-2-again": "duplicate"})
        gens = self.generations()
        self.assertEqual(gens["snapshot-3"]["status"], "incomplete")
        self.assertEqual(gens["snapshot-2"]["status"], "active")
        self.assertEqual([j["kind"] for j in self.jobs()], ["generation"])

    def test_conflicting_snapshot_rejected(self):
        self.publish_inventory(inventory(1), message_id="inv-1")
        self.drain()
        self.publish_inventory(inventory(1, observed_at="2026-11-27T00:00:00Z"), message_id="inv-x")
        self.publish_inventory(inventory(1, snapshot_id="other"), message_id="inv-y")
        self.assertEqual(self.drain()["intake"], {"inventory:rejected": 2})
        self.assertEqual(self.spools[INVENTORY].stats().quarantined, 2)


if __name__ == "__main__":
    unittest.main()
