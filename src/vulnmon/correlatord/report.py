"""Sanitized report snapshots (step 5 design note §8; architecture v0.3 §8.2).

The core reads one consistent WAL snapshot on a separate read-only connection
WITHOUT the writer lock (owner decision Q4), so a large report never blocks
urgent work. The result is published atomically as an immutable JSON file
plus ``latest.json``. ``vulnctl`` reads only these files, never the database.

Included: status, findings with their latest decision, outbox events with
delivery status, deliveries with attempts, recent alerts. Excluded: inventory
and advisory payloads, raw manifests and envelopes, evidence bytes.
"""
from contextlib import ExitStack
import hashlib
import json
import os
import secrets
import sqlite3
import stat

from vulnmon.common.contracts import ContractError, loads
from .persistence.sqlite import SchemaMismatch, Store, iso

REPORT_VERSION = 1
LATEST = "latest.json"
MAX_REPORT_BYTES = 512 * 1024 * 1024
MAX_EVENTS = 50_000
MAX_ALERTS = 200
_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


def _rows(db, sql, *args):
    return [dict(r) for r in db.execute(sql, args)]


def _grouped(db, sql):
    return {r[0]: r[1] for r in db.execute(sql)}


def collect(db, schema_version, max_findings, now):
    """Read every report section inside the caller's single read transaction."""
    version = db.execute("PRAGMA user_version").fetchone()[0]
    if version != schema_version:
        raise SchemaMismatch(f"database schema {version}, expected {schema_version}")
    one = lambda sql: db.execute(sql).fetchone()[0]   # noqa: E731
    findings = Store._findings(db, 0, max_findings + 1)
    truncated = len(findings) > max_findings
    findings = findings[:max_findings]
    for row in findings:
        row["evidence"] = json.loads(row["evidence"])
        row["fingerprint"] = json.loads(row["fingerprint"])
    deliveries = _rows(db, """SELECT id,outbox_id,channel,class,status,deliver_by,
                              next_attempt_at,attempts,succeeded_at,ack_alerted,late_alerted,
                              created_at,updated_at FROM deliveries ORDER BY id LIMIT ?""",
                       MAX_EVENTS)
    attempts = {}
    for row in _rows(db, """SELECT a.delivery_id,a.attempt_id,a.attempt_no,a.status,
                            a.exported_at,a.updated_at FROM delivery_attempts a
                            ORDER BY a.delivery_id,a.attempt_no"""):
        attempts.setdefault(row.pop("delivery_id"), []).append(row)
    receipts = {}
    for row in _rows(db, """SELECT attempt_id,outcome,occurred_at,provider_reference
                            FROM delivery_receipts ORDER BY id"""):
        receipts.setdefault(row.pop("attempt_id"), []).append(row)
    by_event = {}
    for row in deliveries:
        row["attempts"] = attempts.get(row["id"], [])
        for attempt in row["attempts"]:
            attempt["receipts"] = receipts.get(attempt["attempt_id"], [])
        by_event.setdefault(row["outbox_id"], []).append(
            {"channel": row["channel"], "status": row["status"]})
    events = _rows(db, """SELECT id,finding_id,job_id,decision_id,event_type,payload,created_at
                          FROM outbox ORDER BY id DESC LIMIT ?""", MAX_EVENTS)
    for row in events:
        row["payload"] = json.loads(row["payload"])
        row["deliveries"] = by_event.get(row["id"], [])
    events.reverse()
    backlog = {r["class"]: {"count": r["n"], "oldest_due_at": r["due"]} for r in db.execute(
        """SELECT class,COUNT(*) AS n,MIN(next_attempt_at) AS due FROM deliveries
           WHERE status IN ('pending','retry','in_flight') GROUP BY class""")}
    status = {
        "input_seq": one("SELECT value FROM metadata WHERE key='epoch'"),
        "schema_version": version,
        "generations": _rows(db, """SELECT producer,scope,snapshot_id,revision,observed_at,
                                    status,expected_count,staged_through FROM generations
                                    WHERE status!='retired' ORDER BY id LIMIT 100"""),
        "pending_jobs": _grouped(db, """SELECT class,COUNT(*) FROM correlation_jobs
                                        WHERE status='pending' GROUP BY class"""),
        "failed_jobs": one("SELECT COUNT(*) FROM correlation_jobs WHERE status='failed'"),
        "receipts": _grouped(db, "SELECT result,COUNT(*) FROM ingestion_receipts GROUP BY result"),
        "alerts": one("SELECT COUNT(*) FROM alerts"),
        "outbox_events": one("SELECT COUNT(*) FROM outbox"),
        "deliveries": _grouped(db, "SELECT status,COUNT(*) FROM deliveries GROUP BY status"),
        "delivery_backlog": backlog,
        "sqlite_version": sqlite3.sqlite_version,
        "mode": "prototype; fake notification provider only, no live monitoring"}
    return {
        "report_version": REPORT_VERSION,
        "generated_at": iso(now),
        "instance_id": one("SELECT value FROM settings WHERE key='instance_id'"),
        "state_token": Store._state_token(db),
        "status": status,
        "findings": findings,
        "findings_truncated": truncated,
        "events": events,
        "deliveries": deliveries,
        "alerts": _rows(db, "SELECT * FROM alerts ORDER BY id DESC LIMIT ?", MAX_ALERTS)}


def read_snapshot(store, max_findings):
    """One read transaction on a read-only connection; no writer lock taken."""
    db = sqlite3.connect(f"file:{store.path}?mode=ro", uri=True, isolation_level=None,
                         timeout=5)
    try:
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA query_only=ON")
        db.execute("BEGIN")   # deferred: the first read fixes the WAL snapshot
        try:
            return collect(db, store.schema_version, max_findings, store.clock())
        finally:
            db.execute("COMMIT")
    finally:
        db.close()


def _open_dir(path, create):
    if create:
        os.makedirs(path, mode=0o750, exist_ok=True)
    fd = os.open(path, _DIR_FLAGS)
    st = os.fstat(fd)
    if st.st_mode & stat.S_IWOTH or st.st_uid != os.geteuid() and create:
        os.close(fd)
        raise OSError(f"report directory {path} is writable by others or not owned by the core")
    return fd


def _write(dirfd, name, data, replace):
    tmp = f".{name}.{secrets.token_hex(6)}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                 0o640, dir_fd=dirfd)
    try:
        try:
            view = memoryview(data)
            while view:
                view = view[os.write(fd, view):]
            os.fsync(fd)
        finally:
            os.close(fd)
        if replace:
            os.rename(tmp, name, src_dir_fd=dirfd, dst_dir_fd=dirfd)
        else:
            os.link(tmp, name, src_dir_fd=dirfd, dst_dir_fd=dirfd, follow_symlinks=False)
    finally:
        try:
            os.unlink(tmp, dir_fd=dirfd)
        except FileNotFoundError:
            pass


def export(store, cfg):
    """Build, publish and record one report; prune to ``cfg.keep`` files."""
    snapshot = read_snapshot(store, cfg.max_findings)
    data = json.dumps(snapshot, indent=1, sort_keys=True, ensure_ascii=True).encode() + b"\n"
    digest = hashlib.sha256(data).hexdigest()
    name = f"report-{snapshot['generated_at'].replace(':', '').replace('-', '')}-{digest[:8]}.json"
    with ExitStack() as stack:
        dirfd = _open_dir(cfg.path, create=True)
        stack.callback(os.close, dirfd)
        _write(dirfd, name, data, replace=False)
        os.fsync(dirfd)
        _write(dirfd, LATEST, data, replace=True)
        os.fsync(dirfd)
        reports = sorted(n for n in os.listdir(dirfd)
                         if n.startswith("report-") and n.endswith(".json"))
        for old in reports[:-cfg.keep]:
            os.unlink(old, dir_fd=dirfd)
        if len(reports) > cfg.keep:
            os.fsync(dirfd)
    store.record_report(snapshot["generated_at"], snapshot["state_token"], name, digest,
                        len(snapshot["findings"]), snapshot["findings_truncated"])
    return {"name": name, "findings": len(snapshot["findings"]),
            "truncated": snapshot["findings_truncated"]}


def load_latest(path):
    """For readers (vulnctl): the latest snapshot, strictly parsed and bounded."""
    dirfd = _open_dir(path, create=False)
    try:
        fd = os.open(LATEST, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dirfd)
    finally:
        os.close(dirfd)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_REPORT_BYTES:
            raise ContractError("latest report is not a regular file within the size limit")
        chunks = []
        while chunk := os.read(fd, 1 << 20):
            chunks.append(chunk)
    finally:
        os.close(fd)
    report = loads(b"".join(chunks), MAX_REPORT_BYTES)
    if not isinstance(report, dict) or report.get("report_version") != REPORT_VERSION:
        raise ContractError("unsupported report version")
    return report
