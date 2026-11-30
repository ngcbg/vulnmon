# Step 3 design note: targeted jobs, work classes, ingestion receipts and `core run`

**Status:** approved by the owner on 2026-11-30, including all §11 proposals. Implemented on `feature/job-model`. §13 lists where the implementation deviates from this text.
**Implements:** ARCHITECTURE.md v0.3 §9.2, §9.3 (consumer side), §9.5, §9.6, §10.1.
**Base:** `main` @ `13c994f` (steps 0–2 merged).

## 1. Problem

Today every accepted input does three things:

- it increments one global `epoch`;
- it supersedes any unfinished job;
- it starts a full re-check of every active observation against every advisory.

That causes three problems:

1. **Bulk work cancels urgent work.** A large inventory ingest throws away a half-done emergency assessment.
2. **The cost doesn't scale.** One new advisory costs as much as a full reconciliation.
3. **No durable intake.** Inputs come from CLI paths. There are no spools, no ingestion receipts and no quarantine.

## 2. Decisions already agreed (2026-11-30)

| # | Question | Decision |
|---|---|---|
| D1 | Where trusted urgency config lives | A minimal TOML file (`core.toml`), loaded by the core: urgent source names and crown-jewel packages. It is replaced or absorbed by `policy.toml` later. |
| D2 | CLI `ingest-*` | Kept as a dev path, but it **publishes into the spool**. There is only one ingestion path. |
| D3 | Aging rule | A fixed service ratio between classes, plus a hard maximum wait for lower classes. |
| D4 | Global epoch | Kept only as an audit counter, incremented per accepted input. **It is never used for staleness.** |

## 3. Overview

```text
 inventory spool ──┐                       ┌── urgent  ┐
                   ├─ intake (receipts) ──►│   normal  ├─ scheduler ─► bounded batch ─► revalidate ─► decisions + outbox
 intel spool ──────┘        │              └── bulk    ┘     ▲  (one lock unit each step; urgent re-checked every step)
                            └──► targeted jobs ──────────────┘
```

`vulnmon-core run` is one bounded invocation. It repeats the following loop until the work is drained or the time budget runs out:

1. pick the next step by class;
2. execute it as one lock unit, or as one read → evaluate → commit cycle;
3. go back to 1.

## 4. Ingestion receipts and spool intake

### 4.1 Table

```sql
CREATE TABLE ingestion_receipts (
    id INTEGER PRIMARY KEY,
    spool TEXT NOT NULL,              -- configured spool name, e.g. 'intelligence'
    message_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    producer TEXT NOT NULL,
    content_sha256 TEXT NOT NULL,
    input_seq INTEGER NOT NULL,       -- audit counter (D4)
    accepted_at TEXT NOT NULL,
    result TEXT NOT NULL CHECK(result IN ('accepted','duplicate','superseded','rejected')),
    detail TEXT NOT NULL,             -- canonical JSON: generation/revision ids, reason
    UNIQUE(spool, message_id)
);
```

### 4.2 Consumer algorithm (per message)

1. **Read** with `Spool.read(kinds=…, producers=…)`. This checks the envelope, hash, name, kind and producer.
   - If the check fails, the entry is **quarantined** and the reason is recorded in `intake_alerts`, see §4.4.
2. **Look up the receipt** for `(spool, message_id)`. A matching receipt with the same `content_sha256` means the message was already committed, so acknowledge it and stop (a no-op). A matching receipt with a different hash means the message was replaced: quarantine it and raise an alert.
3. **Validate the payload** with `inventoryd` or `inteld`. On failure (`ContractError`): commit a `rejected` receipt, then quarantine the entry.
4. **Commit the effects, the receipt and the targeted job in one transaction.** The receipt lookup is repeated inside that transaction, so a concurrent runner that gets there second becomes a no-op.
5. **Acknowledge** with `Spool.acknowledge`.

**Errors:**
- **Permanent:** `ContractError`, conflicts. The entry is quarantined.
- **Transient:** `LockTimeout`, `sqlite3.Error`, `OSError`. The entry stays in `new/` and is retried on the next run.
- **Poison:** a message that fails transiently *K* times within a run is skipped for the rest of that run. Repeated failure is visible in status. It is never retried in a loop.

**Domain outcomes:**
- **Out-of-order or already superseded revisions are `superseded`.** They are acknowledged, not quarantined. They are legitimate but late, and the receipt makes them visible.
- **Real conflicts are `rejected` and quarantined.** Examples: a snapshot ID reused with different content, or a revision reused with different content.

### 4.3 Inventory intake is resumable bulk work

A snapshot can be up to 64 MiB, so it cannot be staged in one unit. To make staging resumable:

- **Unit 1:** create the generation (`staging`) with a new `staged_through` column set to 0. **No receipt yet**, so the message stays in `new/`.
- **Staging steps:** each step stages one batch and advances `staged_through` with a conditional update, so two runners cannot both advance it. The batch is `components[staged_through : +batch]`. The order is stable because the message bytes are fixed by their hash, and the validator already rejects duplicate component instances.
- **Final unit, in one transaction:**
  - count check;
  - revision check;
  - activation, or `superseded` if a newer revision was activated meanwhile;
  - receipt;
  - generation job.

  The message is acknowledged after that transaction.
- **Caching:** within a run, the parsed snapshot is cached in memory, keyed by `(message_id, sha256)`. After a restart, the message is read again and resumes from `staged_through`.
- **Scheduling:** each staging step is a **bulk**-class scheduler step, so urgent work runs between staging batches.

This also closes the open item from step 2: a refused activation now marks the generation `superseded` instead of leaving it in `staging`.

### 4.4 Intake alerts

There is no alerting path yet; it comes in step 4. Until then, quarantines and conflicts go into a small `intake_alerts` table: `(id, spool, message_id, reason, created_at)`. `status` shows the count and the latest entries. Step 4 exports them as events.

## 5. Targeted jobs

### 5.1 Kinds

| Kind | Created by | Candidate set | Cursor |
|---|---|---|---|
| `advisory` | A new advisory head revision | Active observations with the same `(ecosystem, package)`, × that `vulnerability_id`. If a revision changes `package`, the old package is also a target. | `observation_id` |
| `generation` | Generation activation | That generation's observations × advisory heads for their packages | `(observation_id, vulnerability_id)` |
| `reconcile` | A daily timer (`vulnmon-core enqueue-reconcile`), migration of a pending legacy job, and later policy changes | All active observations × advisory heads (today's query) | `(observation_id, vulnerability_id)` |

### 5.2 Table (replaces `jobs`)

```sql
CREATE TABLE correlation_jobs (
    id INTEGER PRIMARY KEY,
    kind TEXT NOT NULL CHECK(kind IN ('advisory','generation','reconcile','legacy')),
    class TEXT NOT NULL CHECK(class IN ('urgent','normal','bulk')),
    target TEXT NOT NULL,             -- canonical JSON, kind-specific
    status TEXT NOT NULL CHECK(status IN ('pending','done','superseded')),
    observation_cursor INTEGER NOT NULL DEFAULT 0,
    vulnerability_cursor TEXT NOT NULL DEFAULT '',
    input_seq INTEGER NOT NULL,       -- audit: input that created it
    receipt_id INTEGER REFERENCES ingestion_receipts(id),
    attempts INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,         -- UTC; drives aging
    updated_at TEXT NOT NULL
);
CREATE INDEX correlation_jobs_pending ON correlation_jobs(status, class, created_at, id);
```

### 5.3 Staleness per item instead of the global epoch

When a batch is read, each candidate gets a **dependency fingerprint**:

- the observation's `generation_id`;
- the sorted advisory-head revision IDs for `(ecosystem, package, vulnerability_id)`;
- `policy.VERSION`.

At commit, inside the same transaction, the fingerprint is recomputed for every item:

- **The item still matches:** its decision and outbox event are written.
- **The item changed:** it is **dropped** and counted as `stale_items`. It is not requeued.
- **The job's cursor moved** because another runner committed this batch: the whole batch is `StaleBatch`, as today.

**Why dropping is safe.** Every input that can change an item's fingerprint also enqueues a job that covers that item:

- an advisory head change creates an `advisory` job over that package;
- an activation creates a `generation` job over the new generation, and the old generation's items stop being active;
- a policy change will enqueue `reconcile` once policy is versioned config.

So a newer job always re-evaluates a dropped item against current inputs. That job may be one whose fingerprint check is also current. This is the invariant the tests must defend (§9).

**What this fixes.** An unrelated input never invalidates in-flight work. A bulk inventory ingest of scope B cannot cancel an urgent advisory assessment of scope A.

### 5.4 Coalescing and supersession

- **Repeated advisory changes.** When a new advisory revision arrives and there is already a pending, *unstarted* (`cursor = 0`) `advisory` job for the same target, no second job is created. The existing job reads current heads when it runs. The receipt records the job it coalesced into.
- **Replaced generations.** When generation G2 replaces G1 in the same `(producer, scope)`, G1's pending `generation` job is marked `superseded` in the activation transaction. All of its items would be stale anyway.
- **Daily reconcile.** `enqueue-reconcile` does nothing if a `reconcile` job is already pending.

### 5.5 Decisions, findings and outbox

- **Column changes.** `findings.epoch`, `decisions.epoch` and `outbox.epoch` become `job_id REFERENCES correlation_jobs(id)`. The unique keys become `(finding_id, job_id)` and `(finding_id, job_id, event_type)`.
- **Evidence.** `decisions` gains `generation_id` and a `fingerprint` column (canonical JSON). The evidence is then self-describing.
- **The `stale` flag in `findings`.** It no longer means "epoch ≠ current". It becomes "the stored fingerprint ≠ the current fingerprint": the generation is no longer active, or the heads changed. That can be computed directly from the data, without a global counter.
- **Not in scope:** lifecycle for findings whose component disappeared from the new generation (resolved, gone). That is the §7.4 lifecycle work, step 5 or later. It is listed here so that nobody assumes step 3 handles it.

## 6. Work classes and scheduling

### 6.1 Class assignment (trusted config only)

| Work | Class |
|---|---|
| Intelligence intake (one cheap unit per message) | urgent tier, after urgent jobs (§6.2) |
| `advisory` job whose source is in `urgent_sources` **or** whose `(ecosystem, package)` is a crown jewel | urgent |
| Any other `advisory` job | normal |
| `generation` job containing a crown-jewel package | normal, with promotion to urgent proposed as an open question |
| Other `generation` jobs | normal |
| Inventory intake and staging steps | bulk |
| `reconcile` | bulk |

- **When the class is set.** The class is fixed when the job is created and recorded on it. Changing the config affects new jobs only.
- **Manifest content.** Nothing in a manifest (payload fields, labels) influences the class, except the advisory's `source` and `package`. The core checks those values against its own config, and the producer must be allowed for that spool.
- **Why intake is urgent tier.** Intelligence intake is urgent tier because its urgency cannot be known without reading it, and it costs about one millisecond-scale unit per message. A flood of routine advisories therefore delays urgent *matching* only by intake time, and urgent jobs run before further intake.
- **If that proves too slow:** if measurements show the intake backlog matters, add a bounded look-ahead classifier, or a separate urgent intelligence spool fed by a trusted source config. That is deferred.

### 6.2 Selection rule (before every step)

Candidates are re-queried from the database and the spool scan at every step, so urgent work that arrives mid-run is picked up at the next step boundary.

1. **Max wait.** If the oldest pending item of a lower class has waited longer than its `max_wait`, measured from durable `created_at` or the spool file's mtime, it is served now. The defaults are `normal = 300 s` and `bulk = 1800 s`.
2. **Ratio.** If urgent work exists, serve urgent, unless `urgent_ratio` (default 8) urgent steps in a row have run while lower work was waiting. In that case serve one step of the next lower class that has work.
3. **Normal and bulk.** Between the two, the same rule applies with `normal_ratio` (default 4).
4. **Within a class:** urgent jobs, then intake, then the oldest first (`created_at, id`).

The ratio counters live in memory and reset each run. Because the max wait uses durable timestamps, bulk work still progresses across runs under sustained urgent load. Tests check this with a simulated clock.

### 6.3 `vulnmon-core run`

```text
vulnmon-core run --config /etc/vulnmon/core.toml [--budget-seconds 50] [--max-steps N]
```

- **Budget.** The budget is checked before every step. A step that has already started is never interrupted, and each step is bounded by the batch size.
- **Exit.** The run exits when no work is eligible or the budget is spent. It prints a JSON summary: steps per class, items evaluated, stale items, stale batches, quarantined messages, remaining backlog per class, and the oldest age per class.
- **Concurrency.** Overlapping runs (timer plus path activation) are safe. Intake is deduplicated by receipts, and batch commits are checked against the cursor. With systemd, the same service unit won't run twice concurrently anyway.

### 6.4 `core.toml` (minimal, strict)

```toml
[spools.intelligence]
path = "/var/spool/vulnmon/intelligence"
kinds = ["advisory.revision"]
producers = ["parse-ubuntu", "vulnctl-dev"]
# owner_uid = 1234   # optional

[spools.inventory]
path = "/var/spool/vulnmon/inventory"
kinds = ["inventory.snapshot"]
producers = ["inventory-ref", "vulnctl-dev"]

[urgency]
urgent_sources = ["ubuntu-fixture"]
crown_jewels = [ { ecosystem = "deb", package = "example-runtime" } ]

[scheduler]
batch_size = 100
budget_seconds = 50
urgent_ratio = 8
normal_ratio = 4
max_wait_seconds = { normal = 300, bulk = 1800 }
```

- **Parsing** uses the standard library `tomllib`, so it adds no dependency.
- **Unknown keys and wrong types are errors.** The file is meant to be owned by root; checking that ownership is a deployment concern.
- **The database path** comes from `--db` for now, as in `vulnctl`.
- **The config hash** is recorded on each run summary.

## 7. CLI changes (`vulnctl`, dev only)

| Command | After step 3 |
|---|---|
| `init` | Migrates and also runs `ensure()` on the configured spools. |
| `ingest-inventory PATH` / `ingest-advisory PATH` | Wraps the file in a manifest and publishes it to the spool. The producer is `vulnctl-dev` and `message_id = cli-<sha16 of payload>`, so a repeat is idempotent. The command does **not** touch the database. |
| `correlate` | **Removed.** It is replaced by `run`. |
| `run` | Same as `vulnmon-core run`, with the same entry point. |
| `enqueue-reconcile` | New. |
| `status`, `findings`, `events` | Unchanged; they still read the live DB until step 4. `status` adds per-class backlog and oldest age, the receipt counts, and intake alerts. |

`pyproject.toml` gets a second console script: `vulnmon-core = "vulnmon.correlatord.cli:main"`. The DB path still comes from `--db`.

## 8. Migration 0002

### 8.1 Runner change

Adding `superseded` to the `generations` CHECK constraint, and changing the foreign keys in `findings`, `decisions` and `outbox`, all need **table rebuilds**. SQLite's documented rebuild procedure needs `PRAGMA foreign_keys=OFF`. That setting cannot be changed inside a transaction.

Proposal: a migration may start with the header line `-- vulnmon: rebuild`. For such a migration, the runner does this:

1. `PRAGMA foreign_keys=OFF`.
2. `BEGIN IMMEDIATE`; run the SQL; set `user_version`.
3. `PRAGMA foreign_key_check`. **If it returns any row, roll back** and raise `SchemaMismatch`.
4. `COMMIT`.
5. `PRAGMA foreign_keys=ON`, and verify that it took effect.

Migrations without the header behave as today.

### 8.2 Contents

1. **Rebuild `generations`:**
   - add `superseded` to the status CHECK;
   - add `staged_through INTEGER NOT NULL DEFAULT 0`;
   - mark existing `staging` rows as already fully staged, so they can resume or activate.
2. **Create** `ingestion_receipts`, `intake_alerts` and `correlation_jobs`.
3. **Carry over old jobs:**
   - each old `jobs` row becomes a `correlation_jobs` row with `kind='legacy'`, `status='done'` and `id = epoch`, so that existing foreign keys translate one to one;
   - any old job that was `pending` becomes `superseded`, and **one** pending `reconcile` job (bulk) is enqueued in its place, so no work is lost.
4. **Rebuild `findings`, `decisions` and `outbox`** with `job_id`, copying `epoch → job_id`.
5. **Drop** `jobs`. **Keep** `metadata.epoch` as the audit counter (D4).
6. **Tests:**
   - migrating a v1 database that holds findings, decisions, outbox rows and a pending job keeps every row, passes `foreign_key_check`, and leaves exactly one pending reconcile job;
   - migrating a fresh database is the same as running 0001 and then 0002.

## 9. Tests (acceptance for step 3)

**Intake and receipts**
- **Crash points.** Crash at every point of the intake protocol (inject after commit and before acknowledge, and so on). The replay produces exactly one receipt and one set of effects.
- **Duplicates and conflicts.** Same ID with the same hash gives a no-op acknowledge. Same ID with a different hash is quarantined and raises an alert. An invalid payload gives a `rejected` receipt and is quarantined. A transient error leaves the entry in `new/`.
- **Late revisions.** An out-of-order advisory or inventory revision gives a `superseded` receipt and is acknowledged.

**Staging**
- **Resume.** An inventory staging run interrupted after k batches resumes from `staged_through`, with no duplicate rows and no lost rows.
- **Race.** A concurrent activation race marks the loser's generation `superseded`.

**Targeted jobs**
- **Scope.** An advisory job evaluates only observations for its package. A generation job evaluates only that generation.
- **Staleness invariant:**
  - an input that changes an item while its batch is being evaluated causes that item to be dropped;
  - a covering job exists afterwards;
  - when everything is drained, every active `(observation, vulnerability)` pair has a decision whose fingerprint is current.

  This is checked with a property-style test over random interleavings of inputs and batch steps.
- **Unrelated work.** An unrelated input (another scope or another package) committed mid-batch does **not** discard the batch. This is the regression test for problem 1.
- **Coalescing and supersession.** Unstarted advisory jobs are coalesced. A generation job is superseded when its generation is replaced.

**Scheduler**
- **Order.** Urgent work goes first. An urgent advisory published while a bulk reconcile is running is served at the next step boundary.
- **Starvation.** Under sustained urgent load, bulk gets at least one step per `urgent_ratio + 1`, and the max wait forces service. This uses an injected clock.
- **Budget.** The budget is respected, no step is interrupted, and the summary is accurate.
- **Class source.** The class comes only from config. A manifest can't raise its own class.

**Migration:** the tests in §8.2.

All of this runs in the Ubuntu container and in CI.

## 10. Non-goals for step 3

- Delivery spool, receipts import, notify worker, report snapshots: step 4.
- Coverage per capability, provenance, fix availability, the `apt_pkg` matcher: step 5.
- Finding lifecycle (resolved, gone), overrides, approvals.
- Policy versioning as config. `policy.VERSION` stays a constant. The fingerprint already includes it, so a later change triggers re-evaluation through `reconcile`.
- Conservative evaluation of urgent evidence against *staging* observations (§9.6, last sentence). This is noted as a follow-up.
- systemd units and the watchdog.

## 11. Open questions for the owner

1. **Crown-jewel generation jobs.** Should a `generation` job be promoted to **urgent** if the new generation contains a crown-jewel package? The proposal is **normal**. New inventory rarely creates a P0 that the advisory side has not already raised, and urgent capacity should stay reserved for intelligence.
2. **Superseded revisions.** Proposal: they are **acknowledged** with a `superseded` receipt and an intake alert, **not quarantined**. Agree?
3. **Removing `correlate`.** Proposal: drop `vulnctl correlate` outright, since the contracts break freely and there are no users. The alternative is keeping it as a hidden alias for `run` during step 3.
4. **Default numbers:** `urgent_ratio = 8`, `normal_ratio = 4`, `max_wait` 300 s / 1800 s, budget 50 s on a 1-minute timer. These are starting points to tune against measurements.

## 12. Implementation order (one PR, several commits)

1. Migration runner: the rebuild mode and its tests.
2. Migration 0002 and its v1 → v2 tests.
3. Loading `core.toml` and classifying work.
4. Receipts, intake for both spools, resumable staging.
5. Targeted jobs, fingerprint revalidation, coalescing.
6. The scheduler and `vulnmon-core run`, plus `enqueue-reconcile`.
7. The CLI rewiring (`ingest-*` → spool) and the docs (`DEVELOPMENT.md`, `README.md` status).

## 13. Implementation notes and deviations (2026-11-30)

**Owner decisions on §11:** all four proposals were accepted as written.
- Generation jobs are `normal`.
- Late revisions get a `superseded` receipt, are acknowledged and raise an alert.
- `correlate` is removed.
- The default numbers are used.

**Changes found necessary during implementation:**

1. **Stale items: the job re-reads them instead of dropping them** (replaces the drop rule in §5.3). A commit writes items in cursor order up to the first item whose fingerprint changed. It then stops and leaves the cursor just before that item, so the same job re-reads it against current inputs.
   - **Why:** coalescing (§5.4) can merge a new input into a job whose first batch is already being evaluated with `cursor = 0`. Under the drop rule, that batch's commit would skip the new input permanently.
   - **Result:** the invariant no longer depends on another job covering the item.
   - **Testing:** a randomized interleaving test checks it in CI with 12 seeds, and it was stress-checked with 300 more.
2. **Uniqueness of decisions and outbox events.**
   - A job can assess one finding more than once: when a newer generation of the same scope activates mid-job, its observations lie beyond the cursor. The randomized test found this.
   - So `decisions` is unique on `(finding_id, job_id, observation_id)`, and `outbox` gains `decision_id` and is unique on `(decision_id, event_type)`.
   - Reads use the finding's latest decision.
3. **Changing an advisory's package is rejected**, like changing its vulnerability ID already was. Without the finding lifecycle (§10), a job for the old package could not withdraw findings, so the input is refused explicitly rather than handled silently.
4. **Alerts table and failed jobs.** `intake_alerts` became `alerts(category: intake | job)`. Jobs gain a `failed` status: after 5 failed evaluations the job stops and raises an alert, instead of retrying forever.
5. **Spool kinds are fixed per spool, not configurable:**
   - `intelligence` takes `advisory.revision`;
   - `inventory` takes `inventory.snapshot`.

   `core.toml` sets `path`, `producers`, optional `owner_uids` and `max_message_bytes`. Relative paths resolve against the config file's directory.
6. **`decisions` gets no `generation_id` column.** The `fingerprint` JSON already records the generation and the advisory-head IDs.
7. **Migration 0002 also queues a reconcile job for existing findings** (§8.2). Legacy decisions have no fingerprint, so they would otherwise stay stale until the next daily reconcile.
8. **The max wait is measured from the later of two times:** when the oldest item arrived, or when the class was last served in this run. Measuring only from arrival would let one long-overdue reconcile job take every step.
9. **Lock contention stops the run.** A `LockTimeout` ends the run with `stop: lock_busy`, because another core invocation is already draining. The next timer run retries.
10. **A short final batch completes the job in the same commit.** No extra empty step is needed.
