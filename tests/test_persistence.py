import shutil
import sqlite3
import tempfile
import time
import unittest
from pathlib import Path

from vulnmon.correlatord.persistence import sqlite as persistence
from vulnmon.correlatord.persistence.sqlite import (
    LockTimeout, SchemaMismatch, Store, load_migrations,
)

REAL_MIGRATIONS = Path(persistence.__file__).parent / "migrations"
LATEST = len(load_migrations())


def tables(path):
    with sqlite3.connect(path) as db:
        return {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}


class MigrationTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.path = self.dir / "state.db"
        self.migrations = self.dir / "migrations"
        self.migrations.mkdir()
        shutil.copy(REAL_MIGRATIONS / "0001_initial.sql", self.migrations)

    def user_version(self):
        with sqlite3.connect(self.path) as db:
            return db.execute("PRAGMA user_version").fetchone()[0]

    def test_operations_require_explicit_migration(self):
        store = Store(self.path)
        with self.assertRaises(SchemaMismatch):
            store.status()
        self.assertEqual(store.migrate(), {"from": 0, "to": LATEST})
        self.assertEqual(store.migrate(), {"from": LATEST, "to": LATEST})
        self.assertEqual(store.status()["schema_version"], LATEST)

    def test_newer_database_refused(self):
        Store(self.path).migrate()
        with sqlite3.connect(self.path) as db:
            db.execute("PRAGMA user_version = 99")
        with self.assertRaises(SchemaMismatch):
            Store(self.path).migrate()

    def test_sequential_upgrade_and_atomic_failure(self):
        Store(self.path, migrations=self.migrations).migrate()
        (self.migrations / "0002_extra.sql").write_text("CREATE TABLE extra (id INTEGER PRIMARY KEY);")
        (self.migrations / "0003_broken.sql").write_text(
            "CREATE TABLE partial (id INTEGER);\nINSERT INTO missing VALUES (1);")
        with self.assertRaises(sqlite3.OperationalError):
            Store(self.path, migrations=self.migrations).migrate()
        self.assertEqual(self.user_version(), 2)
        self.assertIn("extra", tables(self.path))
        self.assertNotIn("partial", tables(self.path))
        (self.migrations / "0003_broken.sql").write_text("CREATE TABLE fixed (id INTEGER);")
        self.assertEqual(Store(self.path, migrations=self.migrations).migrate(),
                         {"from": 2, "to": 3})

    def test_migration_set_validation(self):
        (self.migrations / "0003_gap.sql").write_text("SELECT 1;")
        with self.assertRaises(SchemaMismatch):
            load_migrations(self.migrations)
        (self.migrations / "0003_gap.sql").unlink()
        for body in ("BEGIN;\nSELECT 1;\nCOMMIT;", "PRAGMA foreign_keys=OFF;",
                     "PRAGMA user_version=7;"):
            (self.migrations / "0002_bad.sql").write_text(body)
            with self.assertRaises(SchemaMismatch):
                load_migrations(self.migrations)

    def test_packaged_migrations_load(self):
        self.assertEqual([v for v, _, _ in load_migrations()], [1, 2, 3, 4])

    def test_rebuild_migration_refuses_foreign_key_violations(self):
        Store(self.path, migrations=self.migrations).migrate()
        (self.migrations / "0002_orphans.sql").write_text(
            "-- vulnmon: rebuild\n"
            "INSERT INTO active_generations VALUES ('p','s',999);")
        with self.assertRaises(SchemaMismatch):
            Store(self.path, migrations=self.migrations).migrate()
        self.assertEqual(self.user_version(), 1)
        with sqlite3.connect(self.path) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM active_generations").fetchone()[0], 0)
        # Foreign keys are enforced again on later connections of the same store.
        (self.migrations / "0002_orphans.sql").write_text(
            "-- vulnmon: rebuild\nCREATE TABLE ok (id INTEGER);")
        store = Store(self.path, migrations=self.migrations)
        store.migrate()
        with store.unit() as db:
            self.assertEqual(db.execute("PRAGMA foreign_keys").fetchone()[0], 1)

    def test_v1_database_upgrades_with_history(self):
        v1 = Store(self.path, migrations=self.migrations)
        v1.migrate()
        with v1.unit() as db:
            db.executescript("""
                BEGIN;
                UPDATE metadata SET value=3 WHERE key='epoch';
                INSERT INTO generations VALUES
                    (1,'p','s','snap-1',1,'2026-11-26T08:00:00Z','h1',2,'active'),
                    (2,'p','s','snap-2',2,'2026-11-27T08:00:00Z','h2',2,'staging');
                INSERT INTO active_generations VALUES ('p','s',1);
                INSERT INTO observations VALUES
                    (1,1,'a','c1','deb','pkg','{}'),(2,1,'a','c2','deb','pkg','{}'),
                    (3,2,'a','c1','deb','pkg','{}');
                INSERT INTO jobs(epoch,status) VALUES (1,'superseded'),(2,'done'),(3,'pending');
                INSERT INTO findings VALUES (1,'p','s','a','c1','V-1','affected','P1',2);
                INSERT INTO decisions VALUES (1,1,2,1,'affected','P1','r','[1]','v1');
                INSERT INTO outbox(id,finding_id,epoch,event_type,payload)
                    VALUES (1,1,2,'finding.assessed','{}');
                COMMIT;""")
        store = Store(self.path)
        self.assertEqual(store.migrate(), {"from": 1, "to": LATEST})
        self.assertNotIn("jobs", tables(self.path))
        with store.unit() as db:
            self.assertEqual(db.execute("PRAGMA foreign_key_check").fetchall(), [])
            jobs = [dict(r) for r in db.execute(
                "SELECT id,kind,class,status FROM correlation_jobs ORDER BY id")]
            gens = {r["snapshot_id"]: dict(r) for r in db.execute("SELECT * FROM generations")}
            finding = dict(db.execute("SELECT * FROM findings").fetchone())
            decision = dict(db.execute("SELECT * FROM decisions").fetchone())
            outbox = dict(db.execute("SELECT * FROM outbox").fetchone())
        self.assertEqual(jobs[:3], [
            {"id": 1, "kind": "legacy", "class": "bulk", "status": "superseded"},
            {"id": 2, "kind": "legacy", "class": "bulk", "status": "done"},
            {"id": 3, "kind": "legacy", "class": "bulk", "status": "superseded"}])
        self.assertEqual([(j["kind"], j["status"]) for j in jobs[3:]], [("reconcile", "pending")])
        self.assertEqual(gens["snap-2"]["staged_through"], 1)
        self.assertEqual(gens["snap-1"]["staged_through"], 2)
        self.assertEqual((finding["job_id"], decision["job_id"], outbox["job_id"]), (2, 2, 2))
        self.assertEqual(outbox["decision_id"], decision["id"])
        self.assertEqual(decision["fingerprint"], '{"legacy":true}')
        self.assertEqual(store.status()["input_seq"], 3)
        self.assertEqual(store.findings(0, 10)[0]["stale"], 1)

    def test_fresh_database_has_no_pending_work(self):
        store = Store(self.path)
        store.migrate()
        self.assertEqual(store.pending_jobs(), {})


class LockTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "state.db"
        self.store = Store(self.path)
        self.store.migrate()

    def test_lock_wait_is_bounded(self):
        with self.store.unit():
            start = time.monotonic()
            with self.assertRaises(LockTimeout):
                Store(self.path, lock_timeout=0.2).status()
            self.assertLess(time.monotonic() - start, 2)
        self.store.status()  # released after the unit


if __name__ == "__main__":
    unittest.main()
