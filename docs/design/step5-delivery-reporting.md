# Step 5 design note: delivery, receipts and report snapshots

**Status:** owner answered §13 on 2026-12-01 and approved implementation after step 4.1 merged (PR #8). Implemented on `feature/delivery-reporting`; §15 lists the implementation notes and deviations.
**Implements:** ARCHITECTURE.md v0.3 §8.1, §8.2 (snapshot reads), §9.4, and §9.5 for the delivery and receipt classes. It closes the rest of review item R-05.
**Base:** `main` @ `b7286f6` (steps 0–4 merged). Branch: `feature/delivery-reporting`.

## 1. Problem

Today the core writes `outbox` rows in the same transaction as decisions, and then nothing happens to them:

1. **Nothing is delivered.** No component reads the outbox. There is no delivery spool, no notify worker and no receipt import, so a P0 decision never leaves the database.
2. **There is no delivery state.** The core cannot tell whether an event was exported, accepted by a provider, delivered or acknowledged, or whether it needs a retry.
3. **`vulnctl` reads the live database.** `status`, `findings` and `events` open `state.db` through `Store.unit()`. v0.3 §8.2 says only the core UID opens it; everyone else reads sanitized, finalized snapshots.

## 2. Overview

```text
           decisions + outbox (same txn, unchanged)
                     │
                     ▼
   core: route ─► delivery row ─► attempt row (envelope stored) ─► publish ─► delivery spool
                     ▲                                                          │
                     │                                                          ▼
   core: import receipt ◄── receipt spool ◄── notify: claim ─► journal ─► provider (fake)
                     │
                     └─► retry / expire / fail + alert

   core: report export (no writer lock) ─► reports/report-<seq>.json ─► vulnctl status|findings|events|deliveries
```

Three new kinds of scheduler step: **export** (core → delivery spool), **receipt intake** (receipt spool → core) and **report export**. One new command: **`vulnmon-notify run`**, a bounded oneshot that never opens the core database.

## 3. Identities and stable IDs

- **Instance ID.** Migration 0003 stores a random `instance_id` (UUID4) in `metadata`. A replay with a fresh database gets a different ID, so its event IDs can never be mistaken for production ones.
- **`event_id`** = `<instance_id>:evt:<outbox.id>`. Stable for the life of the event. Used as the provider idempotency key where a provider supports one.
- **`attempt_id`** = `<event_id>:<channel>:<attempt_no>`. One per export attempt. It is also the spool `message_id` of the envelope.
- **Receipt `message_id`** = `<attempt_id>:<outcome>`. An identical retry of a receipt is a spool duplicate; a second, different receipt for the same attempt and outcome is a `SpoolConflict` and gets quarantined.

## 4. Routing (trusted config)

Each new outbox event is routed in the transaction that creates it, using `[delivery.routes]` in `core.toml`:

```toml
[delivery]
spool = "delivery"           # name of a [spools.*] entry that the core publishes into
routes = { P0 = ["page"], P1 = ["digest"] }   # priority -> channels; anything unlisted is report-only
retry_seconds = [60, 300, 900]
max_attempts = 4
receipt_timeout_seconds = 300
ack_timeout_seconds = 900
```

- A routed event gets one `deliveries` row per channel, status `pending`, with `deliver_by` = event time + the class budget (urgent: 10 min, from §11.3).
- An unrouted event gets no delivery row. It still appears in reports.
- The work class comes from the route, never from the envelope: P0 routes are **urgent**, other routes **normal**.
- **A page is never withdrawn automatically.** If a later decision lowers the priority, that is a new event, routed on its own merits.

## 5. Export (core → delivery spool)

The database and the spool cannot commit together, so export is a three-phase step that is safe to repeat:

1. **Lock unit A:** pick the most urgent due delivery (`pending`, or `retry` with `next_attempt_at <= now`). Insert a `delivery_attempts` row: `attempt_id`, `attempt_no`, status `exporting`, and the **complete envelope JSON and its SHA-256**. Commit.
2. **No lock:** publish exactly the stored envelope to the delivery spool (`urgent=True` for urgent class, so it can use reserved capacity).
3. **Lock unit B:** set the attempt to `exported` with `exported_at`, and the delivery to `in_flight`. Commit.

**Recovery.** At the start of every run, and before choosing work, any attempt still `exporting` is published again from its stored bytes. The bytes are identical, so the spool reports a duplicate, which is fine. A missing envelope is regenerated from the database without changing its identity (§9.4: "regenerate missing envelopes on recovery").

**Spool full.** `SpoolFull` leaves the attempt `exporting`, raises a `delivery` alert and ends the step. The next run retries. Nothing is reported as sent.

### 5.1 Envelope (`delivery.request`, new contract)

Minimum necessary content, validated by `common/delivery.py` and described in `contracts/delivery.schema.json`:

| Field | Content |
|---|---|
| `event_id`, `attempt_id`, `attempt_no`, `channel` | §3 |
| `class`, `priority` | From trusted routing |
| `deliver_by` | UTC deadline |
| `subject` | `vulnerability_id`, `asset_id`, `package`, `installed_version`, `fixed_versions` (known fixes, may be empty), `applicability` |
| `summary` | Plain text up to 512 characters, generated by the core from fixed templates; no source-supplied text |
| `report_ref` | Opaque finding ID for looking it up in a report |

**Not included:** scopes, producer names, evidence, advisory text. Notify holds provider credentials and talks to the outside, so it gets only what a responder needs to start. Versions are included by owner decision (Q3).

## 6. Notify worker (`vulnmon-notify run`)

A bounded oneshot with its own UID, its own config (`notify.toml`) and a **private journal**: a small SQLite file in `/var/lib/vulnmon/notify/`, owned by notify. It is not the core database and contains only envelope data.

Per envelope, in order:

1. Claim it from the delivery spool (protocol v2) and validate it strictly. Invalid → quarantine.
2. Look up `attempt_id` in the journal:
   - **not present:** insert it as `calling` and commit (fsync) **before** calling the provider;
   - **`calling`:** an earlier run crashed during the call. **Do not call again.** The outcome is `ambiguous`;
   - **`result` or `receipted`:** go straight to step 4.
3. Call the provider, using `event_id` as the idempotency key and a hard timeout. Map the result to `accepted` / `delivered` / `failed`; a timeout or a transport error after sending began maps to `ambiguous`. Journal the result.
4. Publish the receipt to the receipt spool (an identical retry is a no-op), mark it `receipted`, then archive the envelope.

So a crash causes at most one repeated provider call, and only when the crash was before step 2 committed. Every other crash produces either the same receipt again or an honest `ambiguous`.

**Provider interface:** `send(envelope) -> Result(outcome, provider_reference, detail)` and `poll(outstanding) -> [Result]` for later outcomes such as `delivered` or `acknowledged`. Step 5 ships only **`FakeProvider`**: its behavior per channel and per event comes from a fixture file (accept, deliver, fail, hang past the timeout, acknowledge after N polls). Real paging providers come in stage 3.

## 7. Receipt import (core)

A third core spool, `receipts`, kind `delivery.receipt`, producer `notify`. Receipts are **urgent** (§9.5). They use the existing ingestion-receipt table for deduplication.

Checks, in one lock unit:

- The `attempt_id` must exist, and its `event_id` and `channel` must match. Otherwise the message is `rejected`, quarantined and a `delivery` alert raised: forged or stale.
- The receipt is recorded in `delivery_receipts` (audit trail, all of them).
- **Attempt state only moves forward:** `exported → accepted → delivered → acknowledged`. `failed` and `ambiguous` are final for that attempt. A late or out-of-order receipt is recorded but does not move the state back.
- **Receipts never touch `findings`, `decisions` or `outbox`.** This is enforced by code structure and by a test.

### 7.1 Retry and timeout decisions

Evaluated on receipt import and by a cheap due-check each run:

| Attempt state | Action |
|---|---|
| `failed` | Delivery → `retry`, `next_attempt_at` from `retry_seconds` |
| `ambiguous` | Same as `failed`. A duplicate page is better than a missed one; the provider idempotency key limits duplicates where supported (Q2) |
| `exported` with no receipt after `receipt_timeout_seconds` | Attempt → `expired` (treated as ambiguous), then retry |
| `accepted` / `delivered` | Delivery → `delivered` (the `delivered` fact is kept separate from `accepted`) |
| `acknowledged` | Delivery → `acknowledged` |
| `delivered` but no acknowledgement after `ack_timeout_seconds` | Alert `ack_overdue`. **No escalation routing yet** (stage 3) |
| `max_attempts` reached | Delivery → `failed`, `delivery` alert |

Every alert is in the report and the status output. The watchdog that reads them independently is stage 3.

## 8. Report snapshots (`vulnctl` stops reading the live DB)

### 8.1 Export

A **bulk** scheduler step, run when the state changed since the last report and `report_interval_seconds` (default 60) has passed, or when the last report is older than `report_max_age_seconds` (default 900).

- **Read:** one read transaction on a separate **read-only** connection, as the core UID, **without the writer lock**. In WAL mode this is a consistent snapshot and does not block writers. The transaction checks `user_version` first and gives up if a migration happened. Row counts are capped (`report_max_findings`, default 50,000); when the cap is hit, the report says so (`truncated: true`).
- **Contents:** `generated_at`, `state_seq` (input sequence and the last outbox ID), `schema_version`, `instance_id`; status (generations, jobs, ingestion receipts, backlog by class); findings with their latest decision and `stale` flag; events with their delivery status; deliveries with their attempts; alerts. **No** evidence blobs, raw payloads or observation JSON.
- **Publish:** write `report-<state_seq>.json` to a temporary file in the reports directory, fsync, rename, fsync the directory; then replace `latest.json` the same way. Keep the last `report_keep` (default 24). Mode `0640`, group `vulnmon-report`.

### 8.2 `vulnctl`

- `status`, `findings`, `events` and the new `deliveries` take `--reports DIR` and read `latest.json`. Every output shows `generated_at` and `age_seconds`. **`--db` is removed from them.**
- `init`, `run` and `enqueue-reconcile` move to `vulnmon-core` only (adding `vulnmon-core init`). After this step `vulnctl` never opens the database, and a test checks that.
- `ingest-*` stays as the dev publisher.
- An on-demand refresh through a command spool is stage 3.

## 9. Scheduler integration

| Step | Class | Candidate age |
|---|---|---|
| Receipt intake | urgent | oldest claimed receipt |
| Export, urgent route | urgent | oldest due urgent delivery |
| Export, normal route | normal | oldest due normal delivery |
| Report export | bulk | time since the state changed |

Within urgent, the order is: receipts, then exports, then urgent correlation jobs, then intelligence intake. The receipt-timeout and acknowledgement checks are one cheap lock unit per run, not a step class. The fairness rules from step 3 are unchanged.

## 10. Migration 0004 (0003 is taken by step 4.1)

- `metadata.instance_id`.
- `deliveries(id, outbox_id, channel, class, status, deliver_by, next_attempt_at, attempts, created_at, updated_at)`, unique `(outbox_id, channel)`; status in `pending, in_flight, retry, delivered, acknowledged, failed`.
- `delivery_attempts(id, delivery_id, attempt_id UNIQUE, attempt_no, status, envelope, envelope_sha256, exported_at, updated_at)`; status in `exporting, exported, accepted, delivered, acknowledged, failed, ambiguous, expired`.
- `delivery_receipts(id, attempt_id, ingestion_receipt_id, outcome, occurred_at, provider_reference, detail)`.
- `reports(seq, state_seq, generated_at, path, sha256)` for the report's own history.
- `alerts.category` gets `delivery` and `report`. That changes a `CHECK`, so the migration uses the rebuild mode.
- **Existing outbox rows are not routed.** Historical events are never paged on upgrade.

## 11. Tests (acceptance for step 5)

- **Atomicity:** an outbox event and its delivery rows commit together or not at all.
- **Export crashes** (`SIGKILL` in `test_crash.py`): after unit A, after publish, after unit B. The result is exactly one envelope, byte-identical, and the attempt ends `exported`.
- **Notify crashes:** after `calling` commits (→ `ambiguous`, no second provider call), after the provider result (→ same receipt), after the receipt publish (→ duplicate, envelope archived).
- **Receipts:** duplicate is a no-op; unknown attempt, mismatched event or channel → rejected, quarantined, alert; out-of-order receipts do not move state back; a receipt never changes a finding.
- **Retry:** fail → retry with backoff; `max_attempts` → `failed` plus alert; no receipt → `expired` → retry; ambiguous → retry with the same `event_id`.
- **Priority:** a P0 export and its receipt make progress while a bulk reconciliation is running (scheduler trace), and the report step does not starve them.
- **Reports:** atomic publish; `vulnctl` works with the database unreadable; report age shown; truncation flagged; no evidence or raw payload fields in the output.
- **Cross-UID** (container): core → delivery spool → notify → receipt spool → core, each as its own UID.
- **End to end with `FakeProvider`:** fixture → P0 finding → page → `delivered` → `acknowledged`, visible in `vulnctl deliveries`.

## 12. Non-goals

- Real paging providers, credentials handling and escalation to a backup route (stage 3).
- The watchdog and the external heartbeat (stage 3).
- The command spool and on-demand report refresh (stage 3).
- A SQLite reporting artifact, rendered daily digests and the exclusion appendix.
- Jira or Confluence publishing.
- systemd units.

## 13. Owner answers (2026-12-01)

| # | Answer |
|---|---|
| Q1 | P0 → `page` channel; P1 → `digest` channel; lower priorities are report-only. |
| Q2 | Retrying ambiguous outcomes, with a possible duplicate page, is an accepted risk at this stage. |
| Q3 | The page also carries versions (installed and known fixed versions), alongside the proposed fields. |
| Q4 | Report export reads without the writer lock. |
| Q5 | Agreed: `init`, `run` and `enqueue-reconcile` move to `vulnmon-core`. |
| Q6 | Defaults accepted. |

In step 5 the digest channel is delivered like any other route (normal class, one envelope per event). Batching events into a periodic digest message is a notify-side concern for stage 3.

### Original questions

1. **Routing default.** Only P0 is delivered (to `page`); P1 and lower appear in reports only. Or should P1 go to a digest channel?
2. **Ambiguous outcomes are retried.** This accepts a possible duplicate page in exchange for not missing one. Agree?
3. **Envelope content.** `vulnerability_id`, `asset_id`, package name, applicability and a templated summary, with no versions, scopes or evidence. Enough for a responder, or too much to give the notify identity?
4. **Report export reads without the writer lock**, using one WAL read transaction as the core UID. The alternative is to read inside lock units, page by page, but then the report would not be one consistent snapshot. The proposal is the lock-free read.
5. **`vulnctl` loses `init`, `run` and `enqueue-reconcile`**, which move to `vulnmon-core`. Agree?
6. **Defaults:** retry `[60, 300, 900]` s, `max_attempts = 4`, receipt timeout 5 min, acknowledgement timeout 15 min, report interval 60 s, maximum report age 15 min, keep 24 reports, cap 50,000 findings.

## 14. Implementation order (one PR, several commits)

1. Migration 0004, routing in `commit_job_batch`, config parsing.
2. Delivery contract, export step and recovery.
3. `notifyd`: journal, `FakeProvider`, `vulnmon-notify run`.
4. Receipt intake, retry, timeout and alerts.
5. Report export, and `vulnctl` reading snapshots only.
6. Crash, cross-UID and end-to-end tests; docs (`protocol.md`, `DEVELOPMENT.md`, `README.md`).

## 15. Implementation notes and deviations (2026-12-01)

- **Delivery state `accepted`.** The §7.1 table mapped provider acceptance to `delivered`. The implementation keeps `accepted` as its own delivery and attempt state, because acceptance and observed delivery are separate facts (architecture §8.1). The acknowledgement timer starts at the first of the two (`succeeded_at`).
- **A late success counts.** A `delivered` or `acknowledged` receipt for an attempt that already expired or failed still moves the *delivery* forward (and is recorded). A failure never moves a successful attempt back.
- **Configuration:** the delivery spool is `[delivery].path`, not a `[spools.*]` name, because `[spools.*]` lists the spools the core consumes. The receipt spool is `[spools.receipts]` (producer `notify`). New: `deliver_within_seconds` (default urgent 600 s, normal 86,400 s) sets `deliver_by`; when it passes without provider acceptance the sweep raises one alert.
- **Envelope subject:** `package` is the binary package name (`component.name`); `fixed_versions` are the distinct fixed versions of the advisory revisions used for the decision. These fields are added to the outbox payload of new events at commit; events from before migration 0004 lack them and are never routed.
- **Rejected receipts** (unknown attempt, event or channel mismatch) are quarantined with an `intake` alert, like every rejected spool message, not a `delivery` alert.
- **Notify:** one run at a time (non-blocking lock next to the journal; a second run ends as `busy`). `vulnmon-notify` exits with status 2 when a run reports errors (review 02 §6); `vulnmon-core` is unchanged for now.
- **CLI:** `vulnmon-core init` migrates only; `--create-spools` creates spools and the report directory for single-UID development. In a two-UID deployment the producer owns `tmp/`, so the core must not create the layout. New: `vulnmon-core report` exports a snapshot immediately.
- **Report scheduling:** the report step is bulk work and competes under the normal fairness rules, so a report can be taken while other work is still pending; the next one follows when the state changed and the interval passed. "State changed" is a cheap token over sequence numbers and `updated_at` maxima (`Store._state_token`). The `reports` table stores the file name, not a path.
- **Known gap (R-12):** within the urgent class the order is receipts, exports, urgent jobs, intelligence intake. A long stream of receipts or exports can therefore delay intelligence intake within an urgent streak; the intra-class allocation of R-12 is still open (before live feeds).
- **Tests:** `tests/test_delivery.py` (routing, atomicity, envelope content, export crashes, priority, notify crash handling, forged/duplicate/out-of-order receipts, retry/backoff/failure, ambiguous retry with the same `event_id`, receipt and acknowledgement timeouts, reports, strict config) and `tests/test_delivery_crash.py` (real `SIGKILL` at 5 export and 5 notify points). The CI smoke test now runs the whole path: ingest → core → fake page → receipt → `vulnctl deliveries` showing `delivered`.
