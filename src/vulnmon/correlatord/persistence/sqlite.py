"""Single-node persistence owned by the core identity (architecture v0.3 §9.2).

Every bounded unit of work acquires the exclusive advisory writer lock, opens a
fresh connection, and closes both before returning. No lock or connection is
held across units, so urgent work can interleave between staging batches and
reconciliation pages. Work that spans units revalidates its preconditions when
it commits (docs/design/step3-job-model.md).
"""
from contextlib import contextmanager
from importlib.resources import files
import fcntl
import json
from pathlib import Path
import re
import sqlite3
import time

from vulnmon.common.contracts import ContractError, canonical, digest
from ._db import _transaction, iso, parse_iso  # noqa: F401  (re-exported)
from .delivery import DeliveryStore
from .interface import MessageMeta, ReceiptConflict, StaleBatch

MAX_JOB_ATTEMPTS = 5
LOCK_POLL_SECONDS = 0.05
CLASSES = ("urgent", "normal", "bulk")
_CLASS_RANK = {name: rank for rank, name in enumerate(CLASSES)}
MIGRATION_NAME = re.compile(r"(\d{4})_[a-z0-9_]+\.sql")
REBUILD_HEADER = "-- vulnmon: rebuild"
TRANSACTION_CONTROL = re.compile(r"^\s*(BEGIN|COMMIT|END|ROLLBACK|SAVEPOINT|RELEASE)\b",
                                 re.IGNORECASE | re.MULTILINE)
PRAGMA_CONTROL = re.compile(r"^\s*PRAGMA\s+(foreign_keys|user_version)\b",
                            re.IGNORECASE | re.MULTILINE)


class LockTimeout(RuntimeError):
    """The writer lock was not obtained within the bounded wait; retry later."""


class SchemaMismatch(RuntimeError):
    pass


def load_migrations(source=None):
    """Return [(version, name, sql)] with contiguous versions starting at 1."""
    source = source or files(__package__).joinpath("migrations")
    found = []
    for item in source.iterdir():
        match = MIGRATION_NAME.fullmatch(item.name)
        if match is None:
            continue
        sql = item.read_text(encoding="utf-8")
        if TRANSACTION_CONTROL.search(sql) or PRAGMA_CONTROL.search(sql):
            raise SchemaMismatch(
                f"migration {item.name} must not control transactions, foreign keys or version")
        found.append((int(match.group(1)), item.name, sql))
    found.sort()
    if [version for version, _, _ in found] != list(range(1, len(found) + 1)):
        raise SchemaMismatch("migration versions must be contiguous from 0001")
    return found


def _job_target(kind, **target):
    return canonical(target) if kind != "reconcile" else "{}"


class Store(DeliveryStore):
    def __init__(self, path, *, lock_timeout=5.0, migrations=None, clock=time.time):
        self.path = Path(path).resolve()
        self.lock_path = Path(str(self.path) + ".writer.lock")
        self.lock_timeout = lock_timeout
        self.migrations = load_migrations(migrations)
        self.schema_version = len(self.migrations)
        self.clock = clock
        # Test hook: called after each unit has released its connection and lock.
        self.after_unit = None

    # -- units of work -----------------------------------------------------

    @contextmanager
    def unit(self, *, migrating=False):
        """One bounded unit: exclusive lock + fresh connection, both released on exit."""
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        # Never unlink the lock file: concurrent processes could lock different inodes.
        lock = open(self.lock_path, "a", encoding="utf-8")
        db = None
        try:
            self._acquire(lock)
            db = sqlite3.connect(self.path, isolation_level=None, timeout=5)
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA busy_timeout=5000")
            if db.execute("PRAGMA journal_mode=WAL").fetchone()[0] != "wal":
                raise RuntimeError("WAL unavailable")
            db.execute("PRAGMA synchronous=FULL")
            db.execute("PRAGMA foreign_keys=ON")
            version = db.execute("PRAGMA user_version").fetchone()[0]
            if version > self.schema_version:
                raise SchemaMismatch(
                    f"database schema {version} is newer than supported {self.schema_version}")
            if not migrating and version != self.schema_version:
                raise SchemaMismatch(
                    f"database schema {version}, expected {self.schema_version}; run init")
            yield db
        finally:
            try:
                if db is not None:
                    if db.in_transaction:
                        db.execute("ROLLBACK")
                    db.close()
            finally:
                lock.close()
        if self.after_unit is not None:
            self.after_unit()

    def _acquire(self, lock):
        # Bounded polling: flock(2) gives no fairness or timeout guarantees.
        deadline = time.monotonic() + self.lock_timeout
        while True:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return
            except BlockingIOError:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise LockTimeout("core writer lock busy; retry later") from None
                time.sleep(min(LOCK_POLL_SECONDS, remaining))

    def migrate(self):
        with self.unit(migrating=True) as db:
            start = current = db.execute("PRAGMA user_version").fetchone()[0]
            for version, name, sql in self.migrations[current:]:
                rebuild = sql.lstrip().startswith(REBUILD_HEADER)
                if rebuild:
                    # Table rebuilds need foreign keys off, which SQLite only allows
                    # outside a transaction; integrity is verified before COMMIT.
                    db.execute("PRAGMA foreign_keys=OFF")
                try:
                    # executescript cannot be parameterized; version is an int from the file name.
                    db.executescript(
                        f"BEGIN IMMEDIATE;\n{sql}\n;PRAGMA user_version = {version:d};")
                    if rebuild:
                        violations = db.execute("PRAGMA foreign_key_check").fetchall()
                        if violations:
                            raise SchemaMismatch(
                                f"migration {name} leaves {len(violations)} foreign key violations")
                    db.execute("COMMIT")
                except BaseException:
                    if db.in_transaction:
                        db.execute("ROLLBACK")
                    raise
                finally:
                    if rebuild:
                        db.execute("PRAGMA foreign_keys=ON")
                        if db.execute("PRAGMA foreign_keys").fetchone()[0] != 1:
                            raise RuntimeError("could not re-enable foreign keys")
                current = version
        return {"from": start, "to": current}

    # -- shared helpers ----------------------------------------------------

    def _now(self):
        return iso(self.clock())

    @staticmethod
    def _next_seq(db):
        """Audit input sequence (formerly the global epoch); never used for staleness."""
        db.execute("UPDATE metadata SET value=value+1 WHERE key='epoch'")
        return db.execute("SELECT value FROM metadata WHERE key='epoch'").fetchone()[0]

    @staticmethod
    def _receipt(db, meta):
        row = db.execute("SELECT * FROM ingestion_receipts WHERE spool=? AND message_id=?",
                         (meta.spool, meta.message_id)).fetchone()
        if row is None:
            return None
        if (row["content_sha256"], row["kind"], row["producer"]) != \
                (meta.content_sha256, meta.kind, meta.producer):
            raise ReceiptConflict(
                f"message {meta.message_id} was already committed with different content")
        return dict(row)

    def _write_receipt(self, db, meta, result, detail):
        seq = self._next_seq(db)
        receipt_id = db.execute(
            """INSERT INTO ingestion_receipts(spool,message_id,kind,producer,content_sha256,
               raw_sha256,input_seq,accepted_at,result,detail) VALUES (?,?,?,?,?,?,?,?,?,?)""",
            (meta.spool, meta.message_id, meta.kind, meta.producer, meta.content_sha256,
             meta.raw_sha256, seq, self._now(), result, canonical(detail))).lastrowid
        return receipt_id, seq

    def _alert(self, db, category, subject, reason):
        db.execute("INSERT INTO alerts(category,subject,reason,created_at) VALUES (?,?,?,?)",
                   (category, subject[:512], str(reason)[:1024], self._now()))

    def _enqueue(self, db, kind, cls, target, seq, receipt_id=None):
        now = self._now()
        return db.execute(
            """INSERT INTO correlation_jobs(kind,class,target,status,input_seq,receipt_id,
               created_at,updated_at) VALUES (?,?,?,'pending',?,?,?,?)""",
            (kind, cls, target, seq, receipt_id, now, now)).lastrowid

    def _settled(self, db, meta, result, detail, alert=None):
        receipt_id, _ = self._write_receipt(db, meta, result, detail)
        if alert:
            self._alert(db, "intake", f"{meta.spool}/{meta.message_id}", alert)
        return {"result": result, "receipt": receipt_id, **detail}

    # -- intake: receipts and alerts ---------------------------------------

    def receipt(self, meta: MessageMeta):
        """Committed receipt for this message, None, or ReceiptConflict."""
        with self.unit() as db:
            return self._receipt(db, meta)

    def reject(self, meta: MessageMeta, reason):
        """Commit a 'rejected' receipt (deterministic payload/domain failure)."""
        with self.unit() as db, _transaction(db):
            existing = self._receipt(db, meta)
            if existing is not None:
                return existing
            self._settled(db, meta, "rejected", {"reason": str(reason)[:1024]},
                          alert=f"rejected: {reason}")
            return self._receipt(db, meta)

    def alert(self, category, subject, reason):
        with self.unit() as db, _transaction(db):
            self._alert(db, category, subject, reason)

    # -- intake: intelligence ----------------------------------------------

    def accept_advisory(self, meta: MessageMeta, advisory, cls):
        """Commit advisory revision, receipt and targeted job in one transaction."""
        if cls not in CLASSES:
            raise ValueError("invalid work class")
        key = (advisory["source"], advisory["advisory_id"])
        payload_hash = digest(advisory)
        with self.unit() as db, _transaction(db):
            existing = self._receipt(db, meta)
            if existing is not None:
                return {"result": "duplicate", "receipt": existing["id"], "replayed": True}
            old = db.execute(
                "SELECT r.* FROM advisory_heads h JOIN advisory_revisions r ON r.id=h.revision_id "
                "WHERE h.source=? AND h.advisory_id=?", key).fetchone()
            if old is not None:
                if old["vulnerability_id"] != advisory["vulnerability_id"]:
                    raise ContractError("changing vulnerability identity requires explicit reconciliation")
                if (old["ecosystem"], old["package"]) != (advisory["ecosystem"], advisory["package"]):
                    raise ContractError("changing the affected package requires explicit reconciliation")
                if advisory["revision"] < old["revision"]:
                    return self._settled(db, meta, "superseded",
                                         {"advisory_revision": old["id"]},
                                         alert="out-of-order advisory revision")
                if advisory["revision"] == old["revision"]:
                    if payload_hash != old["payload_hash"]:
                        raise ContractError("advisory revision reused with different content")
                    return self._settled(db, meta, "duplicate", {"advisory_revision": old["id"]})
            row_id = db.execute(
                """INSERT INTO advisory_revisions(source,advisory_id,vulnerability_id,revision,
                   ecosystem,package,payload_hash,payload) VALUES (?,?,?,?,?,?,?,?)""",
                (*key, advisory["vulnerability_id"], advisory["revision"], advisory["ecosystem"],
                 advisory["package"], payload_hash, canonical(advisory))).lastrowid
            db.execute(
                """INSERT INTO advisory_heads VALUES (?,?,?) ON CONFLICT(source,advisory_id)
                   DO UPDATE SET revision_id=excluded.revision_id""", (*key, row_id))
            target = _job_target("advisory", ecosystem=advisory["ecosystem"],
                                 package=advisory["package"],
                                 vulnerability_id=advisory["vulnerability_id"])
            receipt_id, seq = self._write_receipt(db, meta, "accepted", {"advisory_revision": row_id})
            # Coalesce into an unstarted job for the same target: it reads current heads.
            job = db.execute(
                """SELECT id,class FROM correlation_jobs WHERE kind='advisory' AND status='pending'
                   AND target=? AND observation_cursor=0 AND vulnerability_cursor=''
                   ORDER BY id LIMIT 1""", (target,)).fetchone()
            if job is not None:
                job_id, coalesced = job["id"], True
                if _CLASS_RANK[cls] < _CLASS_RANK[job["class"]]:
                    db.execute("UPDATE correlation_jobs SET class=?,updated_at=? WHERE id=?",
                               (cls, self._now(), job_id))
            else:
                job_id, coalesced = self._enqueue(db, "advisory", cls, target, seq, receipt_id), False
            db.execute("UPDATE ingestion_receipts SET detail=? WHERE id=?",
                       (canonical({"advisory_revision": row_id, "job": job_id,
                                   "coalesced": coalesced}), receipt_id))
        return {"result": "accepted", "receipt": receipt_id, "advisory_revision": row_id,
                "job": job_id, "class": cls, "coalesced": coalesced}

    # -- intake: inventory (resumable bulk staging) ------------------------

    def begin_generation(self, meta: MessageMeta, snapshot):
        """Start or resume staging.

        Returns {"final": True, ...} when the message is settled by this unit
        (duplicate, superseded, incomplete), otherwise the staging state.
        """
        producer, scope = snapshot["producer"], snapshot["scope"]
        revision = snapshot["revision"]
        payload_hash = digest(snapshot)
        with self.unit() as db, _transaction(db):
            existing_receipt = self._receipt(db, meta)
            if existing_receipt is not None:
                return {"final": True, "result": "duplicate", "receipt": existing_receipt["id"],
                        "replayed": True}
            existing = db.execute(
                "SELECT * FROM generations WHERE producer=? AND scope=? AND snapshot_id=?",
                (producer, scope, snapshot["snapshot_id"])).fetchone()
            if existing is not None:
                if existing["payload_hash"] != payload_hash:
                    raise ContractError("snapshot ID reused with different content")
                if existing["status"] == "staging":
                    return {"final": False, "generation": existing["id"],
                            "staged_through": existing["staged_through"],
                            "expected_count": existing["expected_count"]}
                return {"final": True, **self._settled(
                    db, meta, "duplicate",
                    {"generation": existing["id"], "status": existing["status"]})}
            latest = db.execute(
                "SELECT MAX(revision) FROM generations WHERE producer=? AND scope=?",
                (producer, scope)).fetchone()[0]
            if latest is not None and revision == latest:
                raise ContractError("inventory revision reused with a different snapshot")
            if latest is not None and revision < latest:
                return {"final": True, **self._settled(
                    db, meta, "superseded", {"latest_revision": latest},
                    alert="out-of-order inventory revision")}
            state = "staging" if snapshot["complete"] else "incomplete"
            generation = db.execute(
                """INSERT INTO generations(producer,scope,snapshot_id,revision,observed_at,
                   payload_hash,expected_count,status) VALUES (?,?,?,?,?,?,?,?)""",
                (producer, scope, snapshot["snapshot_id"], revision, snapshot["observed_at"],
                 payload_hash, len(snapshot["components"]), state)).lastrowid
            if state == "incomplete":
                return {"final": True, **self._settled(
                    db, meta, "accepted", {"generation": generation, "status": state})}
            return {"final": False, "generation": generation, "staged_through": 0,
                    "expected_count": len(snapshot["components"])}

    def stage_batch(self, generation, start, rows):
        """Stage rows[start:...]; returns the committed staged_through afterwards.

        The conditional cursor update makes concurrent stagers safe: only one
        advances from ``start``; the other learns the current position.
        """
        with self.unit() as db, _transaction(db):
            advanced = db.execute(
                """UPDATE generations SET staged_through=? WHERE id=? AND staged_through=?
                   AND status='staging'""", (start + len(rows), generation, start)).rowcount
            if advanced:
                db.executemany(
                    """INSERT INTO observations(generation_id,asset_id,component_id,ecosystem,
                       package,payload) VALUES (?,?,?,?,?,?)
                       ON CONFLICT(generation_id,asset_id,component_id) DO NOTHING""",
                    [(generation, *row) for row in rows])
            return db.execute("SELECT staged_through FROM generations WHERE id=?",
                              (generation,)).fetchone()[0]

    def activate_generation(self, meta: MessageMeta, generation, cls):
        """Activation, receipt and generation job in one transaction."""
        if cls not in CLASSES:
            raise ValueError("invalid work class")
        with self.unit() as db, _transaction(db):
            existing_receipt = self._receipt(db, meta)
            if existing_receipt is not None:
                return {"result": "duplicate", "receipt": existing_receipt["id"], "replayed": True}
            row = db.execute("SELECT * FROM generations WHERE id=?", (generation,)).fetchone()
            if row["status"] != "staging":
                # Settled by a concurrent runner processing the same snapshot.
                return self._settled(db, meta, "duplicate",
                                     {"generation": generation, "status": row["status"]})
            count = db.execute("SELECT COUNT(*) FROM observations WHERE generation_id=?",
                               (generation,)).fetchone()[0]
            if count != row["expected_count"] or row["staged_through"] != row["expected_count"]:
                raise RuntimeError("staged snapshot count mismatch")
            producer, scope = row["producer"], row["scope"]
            active = db.execute(
                """SELECT g.id,g.revision FROM active_generations a JOIN generations g
                   ON g.id=a.generation_id WHERE a.producer=? AND a.scope=?""",
                (producer, scope)).fetchone()
            if active is not None and active["revision"] >= row["revision"]:
                db.execute("UPDATE generations SET status='superseded' WHERE id=?", (generation,))
                return self._settled(db, meta, "superseded",
                                     {"generation": generation, "active_generation": active["id"]},
                                     alert="a newer inventory revision was activated during staging")
            if active is not None:
                db.execute("UPDATE generations SET status='retired' WHERE id=?", (active["id"],))
                # Every item of the old generation's job would be stale.
                db.execute(
                    """UPDATE correlation_jobs SET status='superseded',updated_at=?
                       WHERE kind='generation' AND status='pending' AND target=?""",
                    (self._now(), _job_target("generation", generation_id=active["id"])))
            db.execute("UPDATE generations SET status='active' WHERE id=?", (generation,))
            db.execute(
                """INSERT INTO active_generations VALUES (?,?,?) ON CONFLICT(producer,scope)
                   DO UPDATE SET generation_id=excluded.generation_id""",
                (producer, scope, generation))
            receipt_id, seq = self._write_receipt(db, meta, "accepted",
                                                  {"generation": generation, "status": "active"})
            job_id = self._enqueue(db, "generation", cls,
                                   _job_target("generation", generation_id=generation),
                                   seq, receipt_id)
            db.execute("UPDATE ingestion_receipts SET detail=? WHERE id=?",
                       (canonical({"generation": generation, "status": "active", "job": job_id}),
                        receipt_id))
        return {"result": "accepted", "receipt": receipt_id, "generation": generation,
                "status": "active", "job": job_id, "class": cls}

    # -- correlation jobs --------------------------------------------------

    def enqueue_reconcile(self):
        with self.unit() as db, _transaction(db):
            row = db.execute("""SELECT id FROM correlation_jobs WHERE kind='reconcile'
                                AND status='pending' ORDER BY id LIMIT 1""").fetchone()
            if row is not None:
                return {"job": row["id"], "created": False}
            seq = db.execute("SELECT value FROM metadata WHERE key='epoch'").fetchone()[0]
            return {"job": self._enqueue(db, "reconcile", "bulk", "{}", seq), "created": True}

    def pending_jobs(self):
        """Oldest pending job and backlog per class."""
        with self.unit() as db:
            result = {}
            for cls in CLASSES:
                row = db.execute(
                    """SELECT id,kind,created_at FROM correlation_jobs
                       WHERE status='pending' AND class=? ORDER BY created_at,id LIMIT 1""",
                    (cls,)).fetchone()
                if row is not None:
                    count = db.execute(
                        "SELECT COUNT(*) FROM correlation_jobs WHERE status='pending' AND class=?",
                        (cls,)).fetchone()[0]
                    result[cls] = {"job": row["id"], "kind": row["kind"],
                                   "created_at": row["created_at"], "count": count}
            return result

    @staticmethod
    def _fingerprint(db, observation_id, vulnerability_id):
        obs = db.execute(
            """SELECT o.generation_id,o.ecosystem,o.package,
                      EXISTS(SELECT 1 FROM active_generations a
                             WHERE a.generation_id=o.generation_id) AS active
               FROM observations o WHERE o.id=?""", (observation_id,)).fetchone()
        heads = [r[0] for r in db.execute(
            """SELECT r.id FROM advisory_revisions r JOIN advisory_heads h ON h.revision_id=r.id
               WHERE r.ecosystem=? AND r.package=? AND r.vulnerability_id=? ORDER BY r.id""",
            (obs["ecosystem"], obs["package"], vulnerability_id))]
        return {"generation_id": obs["generation_id"], "active": bool(obs["active"]),
                "advisory_revisions": heads}

    def next_job_batch(self, job_id, limit):
        """Read one bounded batch of a job; returns (token, candidates) or None.

        Each candidate carries its dependency fingerprint; commit_job_batch
        rechecks it per item instead of comparing a global epoch.
        """
        with self.unit() as db:
            job = db.execute("SELECT * FROM correlation_jobs WHERE id=?", (job_id,)).fetchone()
            if job is None or job["status"] != "pending":
                return None
            cursor = (job["observation_cursor"], job["vulnerability_cursor"])
            target = json.loads(job["target"])
            base = """SELECT DISTINCT o.id AS observation_id, r.vulnerability_id
                      FROM observations o JOIN active_generations g ON o.generation_id=g.generation_id
                      JOIN advisory_revisions r ON r.ecosystem=o.ecosystem AND r.package=o.package
                      JOIN advisory_heads h ON h.revision_id=r.id
                      WHERE (o.id,r.vulnerability_id)>(?,?)"""
            order = " ORDER BY o.id,r.vulnerability_id LIMIT ?"
            if job["kind"] == "reconcile":
                rows = db.execute(base + order, (*cursor, limit)).fetchall()
            elif job["kind"] == "generation":
                rows = db.execute(base + " AND o.generation_id=?" + order,
                                  (*cursor, target["generation_id"], limit)).fetchall()
            elif job["kind"] == "advisory":
                rows = db.execute(
                    base + " AND o.ecosystem=? AND o.package=? AND r.vulnerability_id=?" + order,
                    (*cursor, target["ecosystem"], target["package"],
                     target["vulnerability_id"], limit)).fetchall()
            else:
                raise RuntimeError(f"cannot run {job['kind']} job")
            results = []
            for row in rows:
                obs = db.execute(
                    """SELECT o.*,g.producer,g.scope FROM observations o JOIN generations g
                       ON g.id=o.generation_id WHERE o.id=?""", (row["observation_id"],)).fetchone()
                evidence = db.execute(
                    """SELECT r.id,r.payload FROM advisory_revisions r JOIN advisory_heads h
                       ON h.revision_id=r.id
                       WHERE r.ecosystem=? AND r.package=? AND r.vulnerability_id=? ORDER BY r.id""",
                    (obs["ecosystem"], obs["package"], row["vulnerability_id"])).fetchall()
                results.append({"observation_id": obs["id"], "producer": obs["producer"],
                                "scope": obs["scope"], "asset_id": obs["asset_id"],
                                "component_id": obs["component_id"],
                                "vulnerability_id": row["vulnerability_id"],
                                "component": json.loads(obs["payload"]),
                                "advisories": [json.loads(e["payload"]) for e in evidence],
                                "evidence_ids": [e["id"] for e in evidence],
                                "fingerprint": self._fingerprint(db, obs["id"],
                                                                 row["vulnerability_id"])})
        # A short batch is the last one: its commit also completes the job.
        return (job_id, *cursor, len(rows) < limit), results

    def commit_job_batch(self, token, results, routing=None):
        """Commit items in order up to the first whose dependencies changed.

        ``routing(priority)`` -> [(channel, class, deliver_within_seconds)]: each
        new outbox event gets its deliveries in the same transaction (step 5).

        The cursor stops just before that item, so this job re-reads it (and
        everything after it) against current inputs on its next batch. A stale
        result is never written, and an in-flight batch of a job that a newer
        input coalesced into cannot skip that input (design note §5.3).
        """
        job_id, observation_cursor, vulnerability_cursor, last = token
        cursor = [observation_cursor, vulnerability_cursor]
        written = stale = 0
        with self.unit() as db, _transaction(db):
            job = db.execute("SELECT * FROM correlation_jobs WHERE id=?", (job_id,)).fetchone()
            if job is None or job["status"] != "pending" or \
                    [job["observation_cursor"], job["vulnerability_cursor"]] != cursor:
                raise StaleBatch("job progressed since the batch was read")
            now = self._now()
            if not results:
                db.execute("UPDATE correlation_jobs SET status='done',updated_at=? WHERE id=?",
                           (now, job_id))
                return {"written": 0, "stale_items": 0, "done": True}
            committed = None
            for item in results:
                current = self._fingerprint(db, item["observation_id"], item["vulnerability_id"])
                if current != item["fingerprint"] or not current["active"]:
                    stale = len(results) - written
                    last = False
                    break
                written += 1
                committed = item
                key = tuple(item[k] for k in
                            ("producer", "scope", "asset_id", "component_id", "vulnerability_id"))
                old = db.execute(
                    """SELECT * FROM findings WHERE producer=? AND scope=? AND asset_id=?
                       AND component_id=? AND vulnerability_id=?""", key).fetchone()
                applicability, priority = item["applicability"], item["priority"]
                db.execute(
                    """INSERT INTO findings(producer,scope,asset_id,component_id,vulnerability_id,
                       applicability,priority,job_id) VALUES (?,?,?,?,?,?,?,?)
                       ON CONFLICT(producer,scope,asset_id,component_id,vulnerability_id)
                       DO UPDATE SET applicability=excluded.applicability,
                       priority=excluded.priority,job_id=excluded.job_id""",
                    (*key, applicability, priority, job_id))
                finding_id = db.execute(
                    """SELECT id FROM findings WHERE producer=? AND scope=? AND asset_id=?
                       AND component_id=? AND vulnerability_id=?""", key).fetchone()[0]
                fingerprint = dict(current, policy_version=item["policy_version"])
                del fingerprint["active"]
                decision_id = db.execute(
                    """INSERT INTO decisions(finding_id,job_id,observation_id,applicability,priority,
                       reason,evidence,fingerprint,policy_version) VALUES (?,?,?,?,?,?,?,?,?)""",
                    (finding_id, job_id, item["observation_id"], applicability, priority,
                     item["reason"], canonical(item.get("evidence", item["evidence_ids"])),
                     canonical(fingerprint),
                     item["policy_version"])).lastrowid
                if old is None or (old["applicability"], old["priority"]) != (applicability, priority):
                    component = item["component"]
                    fixed = sorted({a["fixed_version"] for a in item["advisories"]
                                    if a.get("fixed_version")})
                    outbox_id = db.execute(
                        """INSERT INTO outbox(finding_id,job_id,decision_id,event_type,payload)
                           VALUES (?,?,?,?,?)""",
                        (finding_id, job_id, decision_id, "finding.assessed",
                         canonical({"applicability": applicability, "priority": priority,
                                    "reason": item["reason"],
                                    "vulnerability_id": item["vulnerability_id"],
                                    # Step 5 envelope subject (owner decision Q3: versions).
                                    "asset_id": item["asset_id"],
                                    "package": component["name"],
                                    "installed_version": component["version"],
                                    "fixed_versions": fixed}))).lastrowid
                    self._route(db, outbox_id, priority, routing)
            if committed is not None:
                db.execute(
                    """UPDATE correlation_jobs SET observation_cursor=?,vulnerability_cursor=?,
                       status=?,updated_at=? WHERE id=?""",
                    (committed["observation_id"], committed["vulnerability_id"],
                     "done" if last else "pending", now, job_id))
        return {"written": written, "stale_items": stale, "done": bool(last)}

    def job_failed(self, job_id, error):
        """Count a failed evaluation; after MAX_JOB_ATTEMPTS the job fails visibly."""
        with self.unit() as db, _transaction(db):
            db.execute("""UPDATE correlation_jobs SET attempts=attempts+1,updated_at=?
                          WHERE id=? AND status='pending'""", (self._now(), job_id))
            row = db.execute("SELECT attempts,status FROM correlation_jobs WHERE id=?",
                             (job_id,)).fetchone()
            if row["status"] == "pending" and row["attempts"] >= MAX_JOB_ATTEMPTS:
                db.execute("UPDATE correlation_jobs SET status='failed' WHERE id=?", (job_id,))
                self._alert(db, "job", f"job/{job_id}", f"failed after {row['attempts']} attempts: {error}")
                return "failed"
            return row["status"]

    # -- reads (interim: step 4 replaces these with exported snapshots) -----

    def status(self):
        with self.unit() as db:
            def grouped(sql):
                return {r[0]: r[1] for r in db.execute(sql)}
            return {"input_seq": db.execute(
                        "SELECT value FROM metadata WHERE key='epoch'").fetchone()[0],
                    "schema_version": db.execute("PRAGMA user_version").fetchone()[0],
                    "generations": [dict(r) for r in db.execute(
                        """SELECT producer,scope,snapshot_id,revision,observed_at,status,
                                  expected_count,staged_through
                           FROM generations WHERE status!='retired' ORDER BY id LIMIT 100""")],
                    "pending_jobs": grouped("""SELECT class,COUNT(*) FROM correlation_jobs
                                               WHERE status='pending' GROUP BY class"""),
                    "failed_jobs": db.execute(
                        "SELECT COUNT(*) FROM correlation_jobs WHERE status='failed'").fetchone()[0],
                    "receipts": grouped(
                        "SELECT result,COUNT(*) FROM ingestion_receipts GROUP BY result"),
                    "alerts": db.execute("SELECT COUNT(*) FROM alerts").fetchone()[0],
                    "recent_alerts": [dict(r) for r in db.execute(
                        "SELECT * FROM alerts ORDER BY id DESC LIMIT 10")],
                    "outbox_events": db.execute("SELECT COUNT(*) FROM outbox").fetchone()[0],
                    "sqlite_version": sqlite3.sqlite_version,
                    "mode": "offline prototype; no delivery or live monitoring"}

    def findings(self, after, limit):
        with self.unit() as db:
            return self._findings(db, after, limit)

    @classmethod
    def _findings(cls, db, after, limit):
        """Findings with their latest decision; shared with report snapshots."""
        rows = [dict(r) for r in db.execute(
            """SELECT f.*,d.observation_id,d.reason,d.evidence,d.fingerprint,d.policy_version
               FROM findings f JOIN decisions d ON d.id=(
                   SELECT MAX(id) FROM decisions WHERE finding_id=f.id)
               WHERE f.id>? ORDER BY f.id LIMIT ?""", (after, limit))]
        for row in rows:
            # Stale: the decision's inputs are no longer the current inputs.
            current = cls._fingerprint(db, row["observation_id"], row["vulnerability_id"])
            stored = json.loads(row["fingerprint"])
            row["stale"] = int(not current["active"] or stored.get("generation_id")
                               != current["generation_id"] or stored.get(
                                   "advisory_revisions") != current["advisory_revisions"])
        return rows

    # -- report snapshots (step 5 §8) ----------------------------------------

    @staticmethod
    def _state_token(db):
        """Cheap fingerprint of reportable state; a change makes a report due."""
        one = lambda sql: db.execute(sql).fetchone()[0]   # noqa: E731
        return canonical({
            "seq": one("SELECT value FROM metadata WHERE key='epoch'"),
            "decisions": one("SELECT MAX(id) FROM decisions"),
            "alerts": one("SELECT MAX(id) FROM alerts"),
            "receipts": one("SELECT MAX(id) FROM ingestion_receipts"),
            "jobs": one("SELECT MAX(updated_at) FROM correlation_jobs"),
            "staged": one("SELECT TOTAL(staged_through) + COUNT(*) FROM generations"),
            "deliveries": one("SELECT MAX(updated_at) FROM deliveries"),
            "attempts": one("SELECT MAX(updated_at) FROM delivery_attempts")})

    def report_due(self, cfg):
        """(due, seconds overdue or since last report) for the report step."""
        now = self.clock()
        with self.unit() as db:
            last = db.execute("SELECT generated_at,state_token FROM reports "
                              "ORDER BY id DESC LIMIT 1").fetchone()
            if last is None:
                return True, 0.0
            age = now - parse_iso(last["generated_at"])
            if age >= cfg.max_age_seconds:
                return True, age - cfg.max_age_seconds
            if age >= cfg.interval_seconds and self._state_token(db) != last["state_token"]:
                return True, age - cfg.interval_seconds
            return False, None

    def record_report(self, generated_at, state_token, name, sha256, findings, truncated):
        with self.unit() as db, _transaction(db):
            return db.execute(
                """INSERT INTO reports(generated_at,state_token,name,sha256,findings,truncated)
                   VALUES (?,?,?,?,?,?)""",
                (generated_at, state_token, name, sha256, findings, int(truncated))).lastrowid

    def events(self, after, limit):
        with self.unit() as db:
            return [dict(r) for r in db.execute(
                "SELECT * FROM outbox WHERE id>? ORDER BY id LIMIT ?", (after, limit))]
