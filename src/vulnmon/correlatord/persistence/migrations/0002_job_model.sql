-- vulnmon: rebuild
-- Step 3 job model (docs/design/step3-job-model.md §8). Table rebuilds follow
-- SQLite's documented procedure; the runner disables foreign keys for this
-- migration only and refuses to commit if PRAGMA foreign_key_check reports rows.

-- 1. generations: add 'superseded' status and resumable staging progress.
CREATE TABLE generations_v2 (
    id INTEGER PRIMARY KEY,
    producer TEXT NOT NULL,
    scope TEXT NOT NULL,
    snapshot_id TEXT NOT NULL,
    revision INTEGER NOT NULL,
    observed_at TEXT NOT NULL,
    payload_hash TEXT NOT NULL,
    expected_count INTEGER NOT NULL,
    status TEXT NOT NULL
        CHECK(status IN ('staging','active','retired','incomplete','superseded')),
    staged_through INTEGER NOT NULL DEFAULT 0,
    UNIQUE(producer, scope, snapshot_id),
    UNIQUE(producer, scope, revision)
);
INSERT INTO generations_v2
    SELECT g.id, g.producer, g.scope, g.snapshot_id, g.revision, g.observed_at,
           g.payload_hash, g.expected_count, g.status,
           (SELECT COUNT(*) FROM observations o WHERE o.generation_id = g.id)
    FROM generations g;

-- 2. New tables.
CREATE TABLE ingestion_receipts (
    id INTEGER PRIMARY KEY,
    spool TEXT NOT NULL,
    message_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    producer TEXT NOT NULL,
    content_sha256 TEXT NOT NULL,
    input_seq INTEGER NOT NULL,
    accepted_at TEXT NOT NULL,
    result TEXT NOT NULL CHECK(result IN ('accepted','duplicate','superseded','rejected')),
    detail TEXT NOT NULL,
    UNIQUE(spool, message_id)
);
CREATE TABLE alerts (
    id INTEGER PRIMARY KEY,
    category TEXT NOT NULL CHECK(category IN ('intake','job')),
    subject TEXT NOT NULL,
    reason TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE correlation_jobs (
    id INTEGER PRIMARY KEY,
    kind TEXT NOT NULL CHECK(kind IN ('advisory','generation','reconcile','legacy')),
    class TEXT NOT NULL CHECK(class IN ('urgent','normal','bulk')),
    target TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('pending','done','superseded','failed')),
    observation_cursor INTEGER NOT NULL DEFAULT 0,
    vulnerability_cursor TEXT NOT NULL DEFAULT '',
    input_seq INTEGER NOT NULL,
    receipt_id INTEGER REFERENCES ingestion_receipts(id),
    attempts INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

-- 3. Carry old epoch jobs over as legacy rows (id = epoch keeps references 1:1).
INSERT INTO correlation_jobs(id, kind, class, target, status, observation_cursor,
                             vulnerability_cursor, input_seq, created_at, updated_at)
    SELECT epoch, 'legacy', 'bulk', '{}',
           CASE status WHEN 'done' THEN 'done' ELSE 'superseded' END,
           observation_cursor, vulnerability_cursor, epoch,
           replace(created_at, ' ', 'T') || 'Z', replace(created_at, ' ', 'T') || 'Z'
    FROM jobs;
-- Unfinished legacy work, or legacy decisions without a dependency fingerprint,
-- are re-evaluated by one bulk reconciliation.
INSERT INTO correlation_jobs(kind, class, target, status, input_seq, created_at, updated_at)
    SELECT 'reconcile', 'bulk', '{}', 'pending',
           (SELECT value FROM metadata WHERE key = 'epoch'),
           strftime('%Y-%m-%dT%H:%M:%fZ', 'now'), strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
    WHERE EXISTS (SELECT 1 FROM jobs WHERE status = 'pending')
       OR EXISTS (SELECT 1 FROM findings);

-- 4. findings / decisions / outbox reference correlation_jobs instead of jobs.
CREATE TABLE findings_v2 (
    id INTEGER PRIMARY KEY,
    producer TEXT NOT NULL,
    scope TEXT NOT NULL,
    asset_id TEXT NOT NULL,
    component_id TEXT NOT NULL,
    vulnerability_id TEXT NOT NULL,
    applicability TEXT NOT NULL CHECK(applicability IN ('unknown','affected','not_affected','fixed')),
    priority TEXT CHECK(priority IN ('P0','P1')),
    job_id INTEGER NOT NULL REFERENCES correlation_jobs(id),
    UNIQUE(producer, scope, asset_id, component_id, vulnerability_id)
);
INSERT INTO findings_v2
    SELECT id, producer, scope, asset_id, component_id, vulnerability_id,
           applicability, priority, epoch
    FROM findings;
CREATE TABLE decisions_v2 (
    id INTEGER PRIMARY KEY,
    finding_id INTEGER NOT NULL REFERENCES findings(id),
    job_id INTEGER NOT NULL REFERENCES correlation_jobs(id),
    observation_id INTEGER NOT NULL REFERENCES observations(id),
    applicability TEXT NOT NULL,
    priority TEXT,
    reason TEXT NOT NULL,
    evidence TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    policy_version TEXT NOT NULL,
    -- A job may assess a finding twice when a newer generation of its scope
    -- activates mid-job; each (job, observation) pair is assessed once.
    UNIQUE(finding_id, job_id, observation_id)
);
INSERT INTO decisions_v2
    SELECT id, finding_id, epoch, observation_id, applicability, priority, reason,
           evidence, '{"legacy":true}', policy_version
    FROM decisions;
CREATE TABLE outbox_v2 (
    id INTEGER PRIMARY KEY,
    finding_id INTEGER NOT NULL REFERENCES findings(id),
    job_id INTEGER NOT NULL REFERENCES correlation_jobs(id),
    decision_id INTEGER NOT NULL REFERENCES decisions(id),
    event_type TEXT NOT NULL,
    payload TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(decision_id, event_type)
);
INSERT INTO outbox_v2
    SELECT o.id, o.finding_id, o.epoch,
           (SELECT d.id FROM decisions d WHERE d.finding_id = o.finding_id AND d.epoch = o.epoch),
           o.event_type, o.payload, o.created_at
    FROM outbox o;

-- 5. Swap tables. metadata.epoch stays as the audit input sequence (decision D4).
DROP TABLE outbox;
DROP TABLE decisions;
DROP TABLE findings;
DROP TABLE jobs;
DROP TABLE generations;
ALTER TABLE generations_v2 RENAME TO generations;
ALTER TABLE findings_v2 RENAME TO findings;
ALTER TABLE decisions_v2 RENAME TO decisions;
ALTER TABLE outbox_v2 RENAME TO outbox;

CREATE INDEX correlation_jobs_pending ON correlation_jobs(status, class, created_at, id);
CREATE INDEX correlation_jobs_target ON correlation_jobs(kind, status, target);
CREATE INDEX observations_generation ON observations(generation_id, id);
CREATE INDEX decisions_finding ON decisions(finding_id, id);
