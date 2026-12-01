-- vulnmon: rebuild
-- Step 5 delivery, receipts and report snapshots (docs/design/step5-delivery-reporting.md §10).
-- Rebuild mode only because alerts.category gains values (a CHECK change).

-- Instance identity: prefixes every event ID, so a replay with a fresh database
-- can never produce IDs that collide with production ones.
CREATE TABLE settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
INSERT INTO settings VALUES ('instance_id', lower(hex(randomblob(16))));

-- One row per routed (outbox event, channel). Events from before this migration
-- get no row: history is never paged on upgrade.
CREATE TABLE deliveries (
    id INTEGER PRIMARY KEY,
    outbox_id INTEGER NOT NULL REFERENCES outbox(id),
    channel TEXT NOT NULL,
    class TEXT NOT NULL CHECK(class IN ('urgent','normal')),
    status TEXT NOT NULL CHECK(status IN ('pending','in_flight','retry','accepted',
                                          'delivered','acknowledged','failed')),
    deliver_by TEXT NOT NULL,
    next_attempt_at TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    succeeded_at TEXT,                 -- first provider acceptance or delivery
    ack_alerted INTEGER NOT NULL DEFAULT 0 CHECK(ack_alerted IN (0,1)),
    late_alerted INTEGER NOT NULL DEFAULT 0 CHECK(late_alerted IN (0,1)),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(outbox_id, channel)
);
CREATE INDEX deliveries_due ON deliveries(status, class, next_attempt_at, id);

-- The complete envelope manifest is stored before publication, so a re-export
-- after a crash publishes byte-identical content (a spool duplicate).
CREATE TABLE delivery_attempts (
    id INTEGER PRIMARY KEY,
    delivery_id INTEGER NOT NULL REFERENCES deliveries(id),
    attempt_id TEXT NOT NULL UNIQUE,
    attempt_no INTEGER NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('exporting','exported','accepted','delivered',
                                          'acknowledged','failed','ambiguous','expired')),
    manifest TEXT NOT NULL,
    manifest_sha256 TEXT NOT NULL,
    exported_at TEXT,
    updated_at TEXT NOT NULL,
    UNIQUE(delivery_id, attempt_no)
);
CREATE INDEX delivery_attempts_status ON delivery_attempts(status, exported_at);

-- Audit trail: every accepted receipt, including late and out-of-order ones.
CREATE TABLE delivery_receipts (
    id INTEGER PRIMARY KEY,
    attempt_id TEXT NOT NULL REFERENCES delivery_attempts(attempt_id),
    ingestion_receipt_id INTEGER NOT NULL REFERENCES ingestion_receipts(id),
    outcome TEXT NOT NULL CHECK(outcome IN ('accepted','delivered','acknowledged',
                                            'failed','ambiguous')),
    occurred_at TEXT NOT NULL,
    provider_reference TEXT,
    detail TEXT
);

-- History of published report snapshots (the files live in [reports].path).
CREATE TABLE reports (
    id INTEGER PRIMARY KEY,
    generated_at TEXT NOT NULL,
    state_token TEXT NOT NULL,
    name TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    findings INTEGER NOT NULL,
    truncated INTEGER NOT NULL CHECK(truncated IN (0,1))
);

CREATE TABLE alerts_v2 (
    id INTEGER PRIMARY KEY,
    category TEXT NOT NULL CHECK(category IN ('intake','job','delivery','report')),
    subject TEXT NOT NULL,
    reason TEXT NOT NULL,
    created_at TEXT NOT NULL
);
INSERT INTO alerts_v2 SELECT id, category, subject, reason, created_at FROM alerts;
DROP TABLE alerts;
ALTER TABLE alerts_v2 RENAME TO alerts;
