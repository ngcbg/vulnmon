"""Step 5: routing, export, notify worker, receipts, retries and reports.

The matcher is patched to a fixed outcome so the tests do not depend on dpkg:
priorities come from the real policy (edge + RCE + no auth -> P0; affected
internal -> P1).
"""
import json
import os
from unittest import mock

from support import CoreTestCase, advisory, inventory
from vulnmon.cli import main as vulnctl
from vulnmon.common import delivery as contract
from vulnmon.common.contracts import loads
from vulnmon.common.spool import Spool, make_manifest
from vulnmon.correlatord.config import RECEIPTS
from vulnmon.correlatord.matchers import Applicability, Match
from vulnmon.correlatord.report import load_latest
from vulnmon.notifyd import config as notify_config
from vulnmon.notifyd.worker import Notify

AFFECTED = Match(Applicability.AFFECTED, "patched test match")


class DeliveryTestCase(CoreTestCase):
    extra_config = {
        "delivery": {"path": "spool/delivery", "routes": {"P0": ["page"], "P1": ["digest"]},
                     "retry_seconds": [60, 300], "max_attempts": 3,
                     "receipt_timeout_seconds": 300, "ack_timeout_seconds": 900},
        "reports": {"path": "reports", "interval_seconds": 60, "max_age_seconds": 900,
                    "max_findings": 2}}
    page = {"send": ["delivered"], "ack_after_polls": 2}   # acknowledged on the 2nd run

    def setUp(self):
        super().setUp()
        patcher = mock.patch("vulnmon.correlatord.service.reconcile", return_value=AFFECTED)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.calls = self.dir / "calls.log"
        (self.dir / "page.json").write_text(json.dumps(self.page))
        (self.dir / "digest.json").write_text(json.dumps({"send": ["delivered"]}))
        self.notify_config = notify_config.parse({
            "delivery": {"path": "spool/delivery", "producers": ["core"]},
            "receipts": {"path": f"spool/{RECEIPTS}"},
            "journal": {"path": "notify/journal.db"},
            "channels": {name: {"provider": "fake", "fixture": f"{name}.json",
                                "calls_log": "calls.log"} for name in ("page", "digest")}},
            self.dir)
        self.delivery_spool = Spool(self.config.delivery.path)

    def notify(self, **kw):
        result = Notify(self.notify_config, clock=self.clock, **kw).run(budget_seconds=60)
        self.assertEqual(result["errors"], [])
        return result

    def p0(self):
        """One edge component + urgent advisory -> one P0 finding."""
        self.publish_inventory(inventory())
        self.publish_advisory(advisory())
        return self.drain()

    def deliveries(self):
        return self.query("SELECT * FROM deliveries ORDER BY id")

    def attempts(self):
        return self.query("SELECT * FROM delivery_attempts ORDER BY id")

    def envelopes(self):
        spool = self.delivery_spool
        return [spool.read(spool.claim(e)) for e in spool.scan(100)]

    def calls_made(self):
        return self.calls.read_text().split("\n")[:-1] if self.calls.exists() else []


class RoutingAndExportTests(DeliveryTestCase):
    def test_p0_routes_to_page_p1_to_digest_lower_report_only(self):
        self.publish_inventory(inventory(components=[None, {"exposure": "internal"},
                                                     {"exposure": "build-only"}]))
        self.publish_advisory(advisory())
        with mock.patch("vulnmon.correlatord.service.policy.priority",
                        side_effect=["P0", "P1", None]):
            self.drain()
        rows = {(r["channel"], r["class"]) for r in self.deliveries()}
        self.assertEqual(rows, {("page", "urgent"), ("digest", "normal")})
        self.assertEqual(len(self.query("SELECT * FROM outbox")), 3)   # all reported

    def test_event_and_deliveries_commit_atomically(self):
        """Routing fails once inside the commit: the whole batch rolls back. Had the
        outbox row survived alone, the retry would see an unchanged finding and
        never create the delivery."""
        from vulnmon.correlatord.persistence.sqlite import Store
        real, failed = Store._route, []

        def flaky(store, *args):
            if not failed:
                failed.append(True)
                raise RuntimeError("crash in routing")
            return real(store, *args)
        self.publish_inventory(inventory())
        self.publish_advisory(advisory())
        with mock.patch.object(Store, "_route", flaky):
            result = self.runner().run(budget_seconds=60)
        self.assertEqual(len(result["errors"]), 1)
        self.assertEqual((len(self.query("SELECT * FROM outbox")), len(self.deliveries()),
                          len(self.query("SELECT * FROM decisions"))), (1, 1, 1))

    def test_envelope_carries_versions_and_minimum_fields(self):
        self.p0()
        (message,) = self.envelopes()
        envelope = contract.validate(message.payload)
        self.assertEqual(envelope["subject"], {
            "vulnerability_id": "DEMO-VULN-1", "asset_id": "demo-web",
            "package": "example-runtime", "installed_version": "1:1.0-1ubuntu1",
            "fixed_versions": ["1:1.0-1ubuntu2"], "applicability": "affected"})
        self.assertEqual((envelope["priority"], envelope["class"], envelope["channel"]),
                         ("P0", "urgent", "page"))
        self.assertIn("1:1.0-1ubuntu2", envelope["summary"])
        raw = message.raw.decode()
        for private in ("scope", "producer\":\"fixture", "exposure", "os_release", "reason"):
            self.assertNotIn(private, raw)
        self.assertEqual(message.message_id, envelope["attempt_id"])
        self.assertEqual(self.attempts()[0]["status"], "exported")

    def test_export_crash_before_publish_and_before_mark(self):
        for crash in ("publish", "mark"):
            with self.subTest(crash=crash):
                self.setUp()
                self.publish_inventory(inventory())
                self.publish_advisory(advisory())
                target = (self.core.delivery_spool, "publish") if crash == "publish" else \
                    (self.store, "export_published")
                with mock.patch.object(*target, side_effect=OSError("crash")):
                    self.runner().run(budget_seconds=60)
                self.assertEqual(self.attempts()[0]["status"], "exporting")
                self.clock.advance(61)   # export_failed backoff
                self.drain()
                (attempt,) = self.attempts()
                self.assertEqual(attempt["status"], "exported")
                (message,) = self.envelopes()   # exactly one, byte-identical to the stored one
                self.assertEqual(loads(message.raw), loads(attempt["manifest"].encode()))

    def test_urgent_export_not_starved_by_bulk_reconciliation(self):
        self.publish_inventory(inventory(components=[None] * 30))
        self.drain()
        self.store.enqueue_reconcile()
        self.publish_advisory(advisory())
        runner = self.runner()
        runner.run(budget_seconds=60, max_steps=12)
        kinds = [kind for _, kind in runner.trace]
        self.assertIn("export", kinds)
        self.assertLess(kinds.index("export"), kinds.index("job", kinds.index("export"))
                        if "job" in kinds[kinds.index("export"):] else len(kinds))


class NotifyAndReceiptTests(DeliveryTestCase):
    def test_end_to_end_page_delivered_then_acknowledged(self):
        self.p0()
        first = self.notify()
        self.assertEqual((first["delivered"], first["receipts_published"]), (1, 1))
        self.drain()
        self.assertEqual(self.deliveries()[0]["status"], "delivered")
        self.notify()     # one poll -> acknowledged
        self.drain()
        (row,) = self.deliveries()
        self.assertEqual((row["status"], self.attempts()[0]["status"]),
                         ("acknowledged", "acknowledged"))
        self.assertEqual(self.calls_made()[0].split()[0], "send")
        outcomes = [r["outcome"] for r in self.query("SELECT * FROM delivery_receipts")]
        self.assertEqual(outcomes, ["delivered", "acknowledged"])

    def test_crash_during_provider_call_is_ambiguous_not_repeated(self):
        self.p0()
        notify = Notify(self.notify_config, clock=self.clock)
        with mock.patch("vulnmon.notifyd.providers.FakeProvider.send",
                        side_effect=KeyboardInterrupt):   # dies during the call
            with self.assertRaises(KeyboardInterrupt):
                notify.run(budget_seconds=60)
        second = self.notify()
        self.assertEqual(second["ambiguous_after_crash"], 1)
        self.assertEqual(self.calls_made(), [])   # never called again
        self.drain()
        (attempt,) = self.attempts()
        self.assertEqual(attempt["status"], "ambiguous")
        self.assertEqual(self.deliveries()[0]["status"], "retry")   # accepted risk Q2

    def test_crash_after_result_republishes_same_receipt(self):
        self.p0()
        with mock.patch("vulnmon.notifyd.worker.Notify._publish_pending",
                        side_effect=[None, KeyboardInterrupt]):   # dies after journaling
            with self.assertRaises(KeyboardInterrupt):
                Notify(self.notify_config, clock=self.clock).run(budget_seconds=60)
        self.assertEqual(len(self.calls_made()), 1)
        self.notify()
        self.assertEqual(len(self.calls_made()), 2)   # the second line is the poll
        self.assertTrue(self.calls_made()[1].startswith("poll"))
        self.drain()
        self.assertIn(self.deliveries()[0]["status"], ("delivered", "acknowledged"))

    def publish_receipt(self, message_id, **payload):
        (attempt,) = self.attempts()
        envelope = loads(attempt["manifest"].encode())["payload"]
        body = {"event_id": envelope["event_id"], "attempt_id": envelope["attempt_id"],
                "channel": envelope["channel"], "outcome": "delivered",
                "occurred_at": "2026-12-01T10:00:00Z", "provider_reference": None,
                "detail": None, **payload}
        Spool(self.config.spools[RECEIPTS].path).publish(
            make_manifest("delivery.receipt", "notify", message_id, body))

    def test_forged_or_mismatched_receipts_are_rejected(self):
        self.p0()
        findings = self.query("SELECT * FROM findings")
        self.publish_receipt("r-unknown", attempt_id="nope.evt1.page.1")
        self.publish_receipt("r-channel", channel="digest")
        result = self.drain()
        self.assertEqual(result["intake"], {"receipts:rejected": 2})
        self.assertEqual(self.spools[RECEIPTS].stats().quarantined, 2)
        self.assertEqual(self.query("SELECT * FROM delivery_receipts"), [])
        self.assertEqual(self.query("SELECT * FROM findings"), findings)   # never touched
        self.assertEqual(self.deliveries()[0]["status"], "in_flight")

    def test_duplicate_and_out_of_order_receipts(self):
        self.p0()
        self.publish_receipt("r-1", outcome="delivered")
        self.drain()
        self.publish_receipt("r-1", outcome="delivered")       # identical retry
        self.publish_receipt("r-2", outcome="accepted")        # late, lower rank
        self.drain()
        self.assertEqual(self.deliveries()[0]["status"], "delivered")
        self.assertEqual(self.attempts()[0]["status"], "delivered")
        self.assertEqual(len(self.query("SELECT * FROM delivery_receipts")), 2)

    def test_failure_retries_with_backoff_then_fails_with_alert(self):
        self.page = {"send": ["failed"]}
        self.setUp()
        self.p0()
        for attempt in range(1, 4):
            self.notify()
            self.drain()
            row = self.deliveries()[0]
            self.assertEqual(row["attempts"], attempt)
            self.clock.advance(400)
            self.drain()
        self.assertEqual(self.deliveries()[0]["status"], "failed")
        self.assertEqual(len(self.attempts()), 3)
        alerts = self.query("SELECT * FROM alerts WHERE category='delivery'")
        self.assertTrue(any("failed after 3 attempts" in a["reason"] for a in alerts))

    def test_ambiguous_timeout_retries_with_same_event_id(self):
        self.page = {"send": ["timeout", "delivered"]}
        self.setUp()
        self.p0()
        self.notify()
        self.drain()
        self.clock.advance(61)
        self.drain()
        self.notify()
        self.drain()
        first, second = [loads(a["manifest"].encode())["payload"] for a in self.attempts()]
        self.assertEqual(first["event_id"], second["event_id"])
        self.assertEqual([a["status"] for a in self.attempts()], ["ambiguous", "delivered"])

    def test_receipt_timeout_expires_and_ack_overdue_alerts(self):
        self.p0()
        self.clock.advance(301)
        self.drain()     # sweep: expired -> retry
        self.assertEqual(self.attempts()[0]["status"], "expired")
        self.assertEqual(self.deliveries()[0]["status"], "retry")
        self.clock.advance(61)
        self.drain()     # attempt 2 exported
        (self.dir / "page.json").write_text(json.dumps({"send": ["delivered"]}))  # never acked
        self.notify()
        self.drain()
        self.clock.advance(901)
        self.drain()
        reasons = [a["reason"] for a in self.query("SELECT * FROM alerts")]
        self.assertTrue(any("no receipt within" in r for r in reasons))
        self.assertTrue(any("ack_overdue" in r for r in reasons))


class ReportTests(DeliveryTestCase):
    def test_report_published_atomically_and_read_without_database(self):
        self.publish_inventory(inventory(components=[None, None, None]))
        self.publish_advisory(advisory())
        result = self.drain()
        self.assertGreaterEqual(len(result["reports"]), 1)   # bulk work, served by fairness
        self.core.report_step()                              # one after all work is done
        reports = self.config.reports.path
        self.assertTrue((reports / "latest.json").exists())
        self.assertEqual([n for n in os.listdir(reports) if n.startswith(".")], [])
        report = load_latest(reports)
        self.assertTrue(report["findings_truncated"])           # max_findings = 2
        self.assertEqual(len(report["findings"]), 2)
        text = (reports / "latest.json").read_text()
        for private in ('"payload": {"asset_id"', "exposure", "manifest"):
            self.assertNotIn(private, text)
        # vulnctl never touches the database: move it away entirely.
        os.rename(self.dir / "state.db", self.dir / "elsewhere.db")
        with mock.patch("sys.stdout") as out:
            self.assertEqual(vulnctl(["--reports", str(reports), "deliveries"]), 0)
        printed = json.loads("".join(c.args[0] for c in out.write.call_args_list))
        self.assertEqual(printed["deliveries"][0]["channel"], "page")
        self.assertGreaterEqual(printed["report"]["age_seconds"], 0)

    def test_report_only_when_due(self):
        cfg = self.config.reports
        self.assertEqual(self.store.report_due(cfg), (True, 0.0))   # never reported
        self.p0()
        self.core.report_step()
        self.assertEqual(self.store.report_due(cfg)[0], False)
        self.clock.advance(61)
        self.assertEqual(self.store.report_due(cfg)[0], False)     # interval, state unchanged
        self.store.alert("intake", "x", "state change")
        self.assertEqual(self.store.report_due(cfg)[0], True)      # interval and state changed
        self.core.report_step()
        self.clock.advance(901)
        self.assertEqual(self.store.report_due(cfg)[0], True)      # max age forces one

    def test_report_failure_does_not_stop_urgent_work(self):
        self.publish_inventory(inventory())
        self.publish_advisory(advisory())
        with mock.patch("vulnmon.correlatord.report.export", side_effect=OSError("disk")):
            result = self.runner().run(budget_seconds=60)
        self.assertEqual(result["exported"], 1)
        self.assertTrue(any("report" in e for e in result["errors"]))
        self.assertTrue(self.query("SELECT * FROM alerts WHERE category='report'"))


class ConfigTests(DeliveryTestCase):
    def test_strict_delivery_config(self):
        from vulnmon.correlatord.config import ConfigError, parse
        for bad in ({"routes": {"P2": ["page"]}}, {"routes": {"P0": ["Bad Channel"]}},
                    {"routes": {"P0": ["page"]}, "max_attempts": 0},
                    {"routes": {"P0": ["page"]}, "extra": 1}):
            with self.subTest(bad=bad), self.assertRaises(ConfigError):
                parse({"delivery": {"path": "d", **bad}})
