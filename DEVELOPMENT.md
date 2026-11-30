# Development baseline — first vertical slice

Implementation baseline: [architecture v0.2](https://github.com/ngcbg/vulnmon/blob/41aa16d0aa3b54e92bbcb985f772424c30bfb3bf/ARCHITECTURE.md). The current [architecture v0.3](ARCHITECTURE.md) is a proposed revision; this prototype has not yet been reconciled with its requirements. Reconciliation with v0.3 is in progress: steps 0–3 (spool protocol, per-unit lock and migrations, targeted jobs with work classes and spool intake) are implemented; see [docs/design/step3-job-model.md](docs/design/step3-job-model.md). This is an offline fixture prototype, not a monitoring service or a release. No real alerts, network access, LLM calls or production inventory collection occur.

## Run from a checkout

Requirements: Ubuntu/Linux, Python 3.11+, dpkg. The implementation has no third-party runtime Python dependencies. Setuptools >=68 is a build-time dependency if installing the package. The loaded SQLite runtime must be verified against the Ubuntu security/backport status before any production deployment.

```sh
export PYTHONPATH=src
dir=$(mktemp -d)
cat > "$dir/core.toml" <<'TOML'
[spools.intelligence]
path = "spool/intelligence"
producers = ["vulnctl-dev"]
[spools.inventory]
path = "spool/inventory"
producers = ["vulnctl-dev"]
[urgency]
urgent_sources = ["ubuntu-fixture"]
TOML
v() { python3 -m vulnmon.cli --db "$dir/state.db" --config "$dir/core.toml" "$@"; }
v init                                              # migrate + create spools
v ingest-inventory tests/fixtures/inventory.json    # publishes into the inventory spool
v ingest-advisory tests/fixtures/advisory.json      # publishes into the intelligence spool
v run                                               # = vulnmon-core run: intake + jobs
v findings
v events
v status
python3 -m unittest discover -s tests -v
```

`ingest-*` only publish into the spools (producer `vulnctl-dev`, message ID derived from the payload hash, so a repeat is idempotent). The core consumes them in `run`, the single ingestion path. `vulnmon-core --db … --config … run|enqueue-reconcile` is the scheduled entry point; [config/core.example.toml](config/core.example.toml) documents every setting.

### Ubuntu test container

Non-Ubuntu hosts lack `dpkg` and `python3-apt`, so Debian-matching tests are skipped there. Run the suite in an Ubuntu 24.04 container (system Python 3.12, dpkg, python3-apt) matching CI; podman is preferred, docker is used as a fallback. The checkout is mounted read-only and the container has no network.

```sh
contrib/dev/test-ubuntu.sh                       # full unittest discovery
contrib/dev/test-ubuntu.sh python3 -m unittest tests.test_core -v
```

The synthetic fixture describes an affected fictional Ubuntu package with a provisional P0. A fixed build is not a production-verified remediation. CLI JSON output is a development interface; the outbox is evidence of event creation, not a notification delivery queue with consumer leases yet.

## Architectural boundaries

| Requirement | First slice | Deferred |
|---|---|---|
| DB-01 | Exclusive advisory lock held for one bounded unit of work (fresh connection per unit, bounded lock wait) | Core UID and command spool; reads move to exported snapshots |
| DB-02 | Urgent/normal/bulk classes from trusted `core.toml` only; one scheduler (`run`) re-selects work before every step with an 8:1 / 4:1 service ratio and max wait (300 s normal, 1800 s bulk); execution budget; staging and correlation batches each one lock unit; evaluation with no lock held | Latency instrumentation, backpressure on spool admission, urgent look-ahead classification |
| DB-03 | Snapshot generations staged resumably (`staged_through`) from the spool; atomic activation + receipt + generation job; activation refused (`superseded`) if a newer revision won; targeted advisory/generation jobs plus resumable daily `reconcile`; per-item dependency fingerprints (generation, advisory heads) revalidated at commit | Delta protocol, authoritative coverage validation, new-exposure assessment while staging, finding lifecycle for removed components |
| DB-04 | WAL/FULL, foreign keys, timeout, paginated output | Concurrent bounded read-only transactions, checkpoint metrics, independent watchdog, backup/restore |
| DB-05 | Explicit domain persistence interface; ordered transactional migrations applied only by `init` | Alternative backend |

Every CLI command, including reads, takes the exclusive lock for each bounded unit of work. Between units it closes the connection and releases the lock, so a long ingestion or correlation run lets other core invocations interleave. Lock contention is retried for up to 5 seconds, then reported as an explicit, retryable `LockTimeout`. Reads still open the live database. That is interim: step 4 replaces them with exported snapshots. Do not run this on shared filesystems, and do not access the database with external writers.

`vulnctl init` creates or migrates the database. Every other command refuses a schema version that does not match the code.

## Contract semantics

- Full snapshots only, scoped by producer and scope, with monotonically increasing revision and immutable snapshot ID. A complete snapshot's component list is the producer's assertion of coverage, not independently verified coverage. Incomplete snapshots are recorded but never activated. Identical retries are idempotent; interrupted staging can be retried with identical input. No inventory generator is included.
- Component instance IDs are stable within asset and producer/scope; they must not incorporate versions. Source package names are used for Debian package matching when supplied.
- Advisory source, advisory ID and revision identify an immutable normalized revision. The fixture producer supplies a stable vulnerability ID. Multi-vulnerability advisories, aliases, raw evidence and source checkpoints are deferred.
- The special source ubuntu-fixture is trusted only as local synthetic input; never grant that authority to remote content. The normalized affected claim asserts all builds in the given release/architecture and version range are affected; absent lower bound means no lower bound, absent fixed version means no known upper bound. Unrecognized sources, unmatched release/origin/architecture, invalid versions and conflicting claims return unknown.
- Manual boundary validation implements the current fixture subset; JSON Schemas describe the wire shape and are not independently executed at runtime. Source-specific semantics and duplicate checks are additional constraints.
- Policy fixture-policy-v1 is deliberately illustrative, not the approved organizational severity policy. Unknown findings remain visible, and a plausible emergency can receive P0. No SLA clocks or verified closure are implemented.
- Every spool message is settled by exactly one ingestion receipt (`accepted`, `duplicate`, `superseded` or `rejected`) committed with its effects and job; the message is acknowledged only afterwards. A replay is a no-op; the same message ID with different content, invalid manifests and rejected payloads are quarantined with an alert (`alerts` table, shown by `status`). Late revisions are `superseded`, acknowledged and alerted, not quarantined. Changing an advisory's vulnerability ID or package is rejected.
- A new advisory head enqueues an `advisory` job over its package (coalesced into an unstarted job for the same target); an activation enqueues a `generation` job over that generation and supersedes the replaced generation's job; `enqueue-reconcile` queues the daily full pass. Each candidate carries a dependency fingerprint; a commit writes items in order up to the first whose fingerprint changed and leaves the cursor before it, so the job re-reads it against current inputs. Unrelated inputs never discard work. The former global epoch survives only as an audit `input_seq`.
- A finding is `stale` when its latest decision's fingerprint no longer matches current inputs. Stale findings remain visible, never silently disappear or become verified closed. Removal/disposition, retention and source precedence are deferred.
- Decisions and outbox events commit with finding updates; an interrupted batch rolls back with its cursor. A job whose evaluation fails 5 times becomes `failed` with an alert. The outbox is append-only until delivery semantics are designed (step 4). No claim of exactly-once external delivery.

## Spool protocol (v0.3 reconciliation, step 1)

`vulnmon.common.spool` implements the durable filesystem hand-off of architecture v0.3 §9.3. The exact behaviour is specified in [contracts/protocol.md](contracts/protocol.md) and the envelope in [contracts/manifest.schema.json](contracts/manifest.schema.json). It covers:

- no-clobber publication with file and directory sync;
- idempotent retries;
- bounded strict reading that rejects symlinks;
- acknowledgement only after commit;
- bounded quarantine;
- advisory quotas with an urgent reserve.

`tests/test_spool.py` injects crashes and `ENOSPC` at every protocol step. The delivery receipt payload contract is `vulnmon.common.receipts` ([contracts/receipt.schema.json](contracts/receipt.schema.json)).

Since step 3 the core consumes the intelligence and inventory spools (`vulnmon.correlatord.intake`). Delivery export and receipt import follow in step 4.

## Next increment

Implement an authenticated local core service, bounded priority-aware scheduler and separate read-only query path; then incremental correlation, immutable raw evidence and production Ubuntu adapters. Add finding and event contracts, migrations, durable notification leases/retries, independent health checks and point-in-time replay before live alerting. Run fault-injection and representative storage/load tests on the target VM.

Reserved modules are intentionally importable packages with no runtime behaviour. Web UI, systemd services and external inventory production remain outside this increment.
