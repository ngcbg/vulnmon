"""Private attempt journal of the notify identity (step 5 design note §6).

A small SQLite file owned by notify, holding envelope identities and outcomes
only; it is not, and never opens, the core database. The 'calling' state is
committed BEFORE the provider is called, so a crash during the call is
reported as 'ambiguous' instead of calling again.
"""
import json
from pathlib import Path
import sqlite3

from vulnmon.common.contracts import canonical

SCHEMA = """
CREATE TABLE IF NOT EXISTS attempts (
    attempt_id TEXT PRIMARY KEY,
    event_id TEXT NOT NULL,
    channel TEXT NOT NULL,
    class TEXT NOT NULL,
    state TEXT NOT NULL CHECK(state IN ('calling','result')),
    outcome TEXT,
    provider_reference TEXT,
    polls INTEGER NOT NULL DEFAULT 0,
    open INTEGER NOT NULL DEFAULT 0 CHECK(open IN (0,1)),  -- awaiting later outcomes
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS receipts (
    message_id TEXT PRIMARY KEY,
    attempt_id TEXT NOT NULL REFERENCES attempts(attempt_id),
    urgent INTEGER NOT NULL,
    payload TEXT NOT NULL,
    published INTEGER NOT NULL DEFAULT 0 CHECK(published IN (0,1))
);
"""


class Journal:
    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.db = sqlite3.connect(self.path, isolation_level=None, timeout=5)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.execute("PRAGMA foreign_keys=ON")
        self.db.executescript(SCHEMA)

    def close(self):
        self.db.close()

    def _tx(self, *statements):
        self.db.execute("BEGIN IMMEDIATE")
        try:
            for sql, args in statements:
                self.db.execute(sql, args)
            self.db.execute("COMMIT")
        except BaseException:
            if self.db.in_transaction:
                self.db.execute("ROLLBACK")
            raise

    def get(self, attempt_id):
        row = self.db.execute("SELECT * FROM attempts WHERE attempt_id=?",
                              (attempt_id,)).fetchone()
        return None if row is None else dict(row)

    def begin(self, envelope, now):
        self._tx(("""INSERT INTO attempts(attempt_id,event_id,channel,class,state,created_at)
                     VALUES (?,?,?,?,'calling',?)""",
                  (envelope["attempt_id"], envelope["event_id"], envelope["channel"],
                   envelope["class"], now)))

    def record(self, attempt, outcome, reference, detail, now, *, still_open):
        """Store an outcome and its receipt payload in one transaction (idempotent)."""
        payload = {"event_id": attempt["event_id"], "attempt_id": attempt["attempt_id"],
                   "channel": attempt["channel"], "outcome": outcome, "occurred_at": now,
                   "provider_reference": reference, "detail": detail}
        message_id = f"{attempt['attempt_id']}.{outcome}"
        self._tx(
            ("""UPDATE attempts SET state='result',outcome=?,provider_reference=?,open=?
                WHERE attempt_id=?""",
             (outcome, reference, int(still_open), attempt["attempt_id"])),
            ("""INSERT OR IGNORE INTO receipts(message_id,attempt_id,urgent,payload)
                VALUES (?,?,?,?)""",
             (message_id, attempt["attempt_id"], int(attempt["class"] == "urgent"),
              canonical(payload))))

    def count_poll(self, attempt_id):
        self._tx(("UPDATE attempts SET polls=polls+1 WHERE attempt_id=?", (attempt_id,)))

    def unpublished(self, attempt_id=None):
        sql = "SELECT * FROM receipts WHERE published=0"
        args = ()
        if attempt_id is not None:
            sql += " AND attempt_id=?"
            args = (attempt_id,)
        return [dict(r, payload=json.loads(r["payload"]))
                for r in self.db.execute(sql + " ORDER BY rowid", args)]

    def published(self, message_id):
        self._tx(("UPDATE receipts SET published=1 WHERE message_id=?", (message_id,)))

    def open_attempts(self, limit=100):
        return [dict(r) for r in self.db.execute(
            "SELECT * FROM attempts WHERE open=1 ORDER BY created_at LIMIT ?", (limit,))]
