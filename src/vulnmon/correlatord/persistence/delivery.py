"""Delivery state in the core database (step 5 design note §4-§7).

Mixed into ``Store``: every method is one bounded unit of work. Receipts only
ever touch the delivery tables, never findings, decisions or the outbox.
"""
import hashlib
import json

from vulnmon.common import delivery as contract
from vulnmon.common.contracts import ContractError, canonical
from vulnmon.common.spool import make_manifest

from ._db import _transaction, iso
from .interface import MessageMeta

SUCCESS_RANK = {"accepted": 1, "delivered": 2, "acknowledged": 3}
ATTEMPT_OPEN = ("exporting", "exported", "accepted")
DELIVERY_OPEN = ("pending", "in_flight", "retry")
EXPORT_BACKOFF_SECONDS = 60



class DeliveryStore:
    # -- routing (inside commit_job_batch's transaction) -------------------

    def _route(self, db, outbox_id, priority, routing):
        """Create one delivery per routed channel, atomically with the outbox event."""
        if routing is None or priority is None:
            return 0
        now = self.clock()
        routes = routing(priority)
        for channel, cls, within in routes:
            db.execute(
                """INSERT INTO deliveries(outbox_id,channel,class,status,deliver_by,
                   next_attempt_at,created_at,updated_at) VALUES (?,?,?,'pending',?,?,?,?)""",
                (outbox_id, channel, cls, iso(now + within), iso(now),
                 iso(now), iso(now)))
        return len(routes)

    # -- export (core -> delivery spool) -----------------------------------

    _DUE = """FROM deliveries d WHERE d.next_attempt_at<=? AND (d.status IN ('pending','retry')
              OR EXISTS(SELECT 1 FROM delivery_attempts a
                        WHERE a.delivery_id=d.id AND a.status='exporting'))"""

    def pending_deliveries(self, now=None):
        """{class: {"delivery", "due_at", "count"}} of deliveries due for (re)export."""
        now_iso = iso(self.clock() if now is None else now)
        with self.unit() as db:
            result = {}
            for cls in ("urgent", "normal"):
                row = db.execute(
                    f"SELECT d.id,d.next_attempt_at {self._DUE} AND d.class=? "
                    "ORDER BY d.next_attempt_at,d.id LIMIT 1", (now_iso, cls)).fetchone()
                if row is not None:
                    count = db.execute(f"SELECT COUNT(*) {self._DUE} AND d.class=?",
                                       (now_iso, cls)).fetchone()[0]
                    result[cls] = {"delivery": row["id"], "due_at": row["next_attempt_at"],
                                   "count": count}
            return result

    def begin_export(self, delivery_id):
        """Unit A: create the attempt with its complete envelope, or return the one
        left 'exporting' by an interrupted export. None if nothing is due."""
        now = self.clock()
        with self.unit() as db, _transaction(db):
            row = db.execute("SELECT * FROM deliveries WHERE id=?", (delivery_id,)).fetchone()
            if row is None or row["next_attempt_at"] > iso(now):
                return None
            open_attempt = db.execute(
                """SELECT attempt_id,manifest FROM delivery_attempts
                   WHERE delivery_id=? AND status='exporting'""", (delivery_id,)).fetchone()
            if open_attempt is not None:
                return {"attempt_id": open_attempt["attempt_id"], "class": row["class"],
                        "manifest": open_attempt["manifest"], "delivery": delivery_id,
                        "recovered": True}
            if row["status"] not in ("pending", "retry"):
                return None
            event = db.execute(
                """SELECT o.id,o.payload,o.finding_id,f.priority FROM outbox o
                   JOIN findings f ON f.id=o.finding_id WHERE o.id=?""",
                (row["outbox_id"],)).fetchone()
            data = json.loads(event["payload"])
            instance = db.execute(
                "SELECT value FROM settings WHERE key='instance_id'").fetchone()[0]
            number = row["attempts"] + 1
            event_id = contract.event_id(instance, event["id"])
            attempt = contract.attempt_id(event_id, row["channel"], number)
            subject = {"vulnerability_id": data["vulnerability_id"],
                       "asset_id": data["asset_id"], "package": data["package"],
                       "installed_version": data["installed_version"],
                       "fixed_versions": data["fixed_versions"],
                       "applicability": data["applicability"]}
            payload = contract.validate({
                "event_id": event_id, "attempt_id": attempt, "attempt_no": number,
                "channel": row["channel"], "class": row["class"], "priority": data["priority"],
                "deliver_by": row["deliver_by"], "subject": subject,
                "summary": contract.summary(subject, data["priority"]),
                "report_ref": event["finding_id"]})
            manifest = canonical(make_manifest(contract.KIND, contract.PRODUCER, attempt,
                                               payload, iso(now)))
            db.execute(
                """INSERT INTO delivery_attempts(delivery_id,attempt_id,attempt_no,status,
                   manifest,manifest_sha256,updated_at) VALUES (?,?,?,'exporting',?,?,?)""",
                (delivery_id, attempt, number, manifest,
                 hashlib.sha256(manifest.encode()).hexdigest(), iso(now)))
            db.execute("""UPDATE deliveries SET status='in_flight',attempts=?,updated_at=?
                          WHERE id=?""", (number, iso(now), delivery_id))
        return {"attempt_id": attempt, "class": row["class"], "manifest": manifest,
                "delivery": delivery_id, "recovered": False}

    def export_published(self, attempt_id):
        """Unit B: the envelope is durably in the delivery spool."""
        now = iso(self.clock())
        with self.unit() as db, _transaction(db):
            db.execute("""UPDATE delivery_attempts SET status='exported',exported_at=?,updated_at=?
                          WHERE attempt_id=? AND status='exporting'""", (now, now, attempt_id))

    def export_failed(self, delivery_id, reason):
        """Publication failed (spool full, disk full): the attempt stays 'exporting'."""
        now = self.clock()
        with self.unit() as db, _transaction(db):
            db.execute("UPDATE deliveries SET next_attempt_at=?,updated_at=? WHERE id=?",
                       (iso(now + EXPORT_BACKOFF_SECONDS), iso(now), delivery_id))
            self._alert(db, "delivery", f"delivery/{delivery_id}",
                        f"export failed, retry in {EXPORT_BACKOFF_SECONDS}s: {reason}")

    # -- receipts (notify -> core) -----------------------------------------

    def _retry_or_fail(self, db, delivery, cfg, now, why):
        if delivery["attempts"] >= cfg.max_attempts:
            db.execute("UPDATE deliveries SET status='failed',updated_at=? WHERE id=?",
                       (iso(now), delivery["id"]))
            self._alert(db, "delivery", f"delivery/{delivery['id']}",
                        f"failed after {delivery['attempts']} attempts: {why}")
            return "failed"
        delay = cfg.retry_seconds[min(delivery["attempts"], len(cfg.retry_seconds)) - 1]
        db.execute("""UPDATE deliveries SET status='retry',next_attempt_at=?,updated_at=?
                      WHERE id=?""", (iso(now + delay), iso(now), delivery["id"]))
        return "retry"

    def accept_delivery_receipt(self, meta: MessageMeta, receipt, cfg):
        """Record a receipt and move delivery state forward; never touches findings."""
        now = self.clock()
        with self.unit() as db, _transaction(db):
            existing = self._receipt(db, meta)
            if existing is not None:
                return {"result": "duplicate", "receipt": existing["id"], "replayed": True}
            attempt = db.execute(
                """SELECT a.*,d.channel FROM delivery_attempts a
                   JOIN deliveries d ON d.id=a.delivery_id WHERE a.attempt_id=?""",
                (receipt["attempt_id"],)).fetchone()
            if attempt is None:
                raise ContractError("receipt for an unknown attempt")
            exported = json.loads(attempt["manifest"])["payload"]
            if (receipt["event_id"], receipt["channel"]) != (exported["event_id"],
                                                             attempt["channel"]):
                raise ContractError("receipt event or channel does not match the attempt")
            receipt_id, _ = self._write_receipt(db, meta, "accepted",
                                                {"attempt_id": receipt["attempt_id"],
                                                 "outcome": receipt["outcome"]})
            db.execute(
                """INSERT INTO delivery_receipts(attempt_id,ingestion_receipt_id,outcome,
                   occurred_at,provider_reference,detail) VALUES (?,?,?,?,?,?)""",
                (receipt["attempt_id"], receipt_id, receipt["outcome"], receipt["occurred_at"],
                 receipt["provider_reference"], receipt["detail"]))
            delivery = db.execute("SELECT * FROM deliveries WHERE id=?",
                                  (attempt["delivery_id"],)).fetchone()
            effect = self._apply_outcome(db, attempt, delivery, receipt["outcome"], cfg, now)
        return {"result": "accepted", "receipt": receipt_id, "attempt": receipt["attempt_id"],
                "outcome": receipt["outcome"], "effect": effect}

    def _apply_outcome(self, db, attempt, delivery, outcome, cfg, now):
        stamp = iso(now)
        if outcome in SUCCESS_RANK:
            rank = SUCCESS_RANK[outcome]
            if attempt["status"] in ("exporting", "exported") or (
                    attempt["status"] in SUCCESS_RANK and rank > SUCCESS_RANK[attempt["status"]]):
                db.execute("UPDATE delivery_attempts SET status=?,updated_at=? WHERE id=?",
                           (outcome, stamp, attempt["id"]))
            # A late success also counts at delivery level, even after a retry or failure.
            if rank > SUCCESS_RANK.get(delivery["status"], 0):
                db.execute(
                    """UPDATE deliveries SET status=?,updated_at=?,
                       succeeded_at=COALESCE(succeeded_at,?) WHERE id=?""",
                    (outcome, stamp, stamp, delivery["id"]))
                return f"delivery {outcome}"
            return "recorded"
        # failed / ambiguous: final for this attempt, unless it already succeeded.
        if attempt["status"] not in ATTEMPT_OPEN:
            return "recorded (attempt already settled)"
        db.execute("UPDATE delivery_attempts SET status=?,updated_at=? WHERE id=?",
                   (outcome, stamp, attempt["id"]))
        latest = attempt["attempt_no"] == delivery["attempts"]
        if latest and delivery["status"] in ("in_flight", "accepted"):
            return self._retry_or_fail(db, delivery, cfg, now, f"attempt {outcome}")
        return "recorded"

    # -- timeouts (one cheap unit per scheduler run) -----------------------

    def delivery_sweep(self, cfg):
        """Expire attempts without a receipt; alert overdue acknowledgements and
        missed delivery deadlines. Returns counts."""
        now = self.clock()
        stamp = iso(now)
        result = {"expired": 0, "ack_overdue": 0, "late": 0}
        with self.unit() as db, _transaction(db):
            stale = db.execute(
                """SELECT * FROM delivery_attempts WHERE status='exported' AND exported_at<=?""",
                (iso(now - cfg.receipt_timeout_seconds),)).fetchall()
            for attempt in stale:
                delivery = db.execute("SELECT * FROM deliveries WHERE id=?",
                                      (attempt["delivery_id"],)).fetchone()
                db.execute("UPDATE delivery_attempts SET status='expired',updated_at=? WHERE id=?",
                           (stamp, attempt["id"]))
                result["expired"] += 1
                self._alert(db, "delivery", f"attempt/{attempt['attempt_id']}",
                            f"no receipt within {cfg.receipt_timeout_seconds:g}s")
                if attempt["attempt_no"] == delivery["attempts"] and \
                        delivery["status"] == "in_flight":
                    self._retry_or_fail(db, delivery, cfg, now, "receipt timeout")
            for row in db.execute(
                    """SELECT id FROM deliveries WHERE class='urgent' AND ack_alerted=0
                       AND status IN ('accepted','delivered') AND succeeded_at<=?""",
                    (iso(now - cfg.ack_timeout_seconds),)).fetchall():
                db.execute("UPDATE deliveries SET ack_alerted=1 WHERE id=?", (row["id"],))
                self._alert(db, "delivery", f"delivery/{row['id']}",
                            f"ack_overdue: no acknowledgement within {cfg.ack_timeout_seconds:g}s")
                result["ack_overdue"] += 1
            for row in db.execute(
                    f"""SELECT id FROM deliveries WHERE late_alerted=0 AND deliver_by<=?
                        AND status IN {DELIVERY_OPEN}""", (stamp,)).fetchall():
                db.execute("UPDATE deliveries SET late_alerted=1 WHERE id=?", (row["id"],))
                self._alert(db, "delivery", f"delivery/{row['id']}",
                            "deliver_by passed without provider acceptance")
                result["late"] += 1
        return result
