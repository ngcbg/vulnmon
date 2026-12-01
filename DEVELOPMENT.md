# Development baseline — first vertical slice

Implementation baseline: [architecture v0.2](https://github.com/ngcbg/vulnmon/blob/41aa16d0aa3b54e92bbcb985f772424c30bfb3bf/ARCHITECTURE.md). The current [architecture v0.3](ARCHITECTURE.md) is a proposed revision; this prototype has not yet been reconciled with its requirements. Reconciliation with v0.3 is in progress: steps 0–5 (spool protocol v2.1, per-unit lock and migrations, targeted jobs with work classes and spool intake, delivery with a fake provider, receipts and report snapshots) are implemented; see [docs/design/](docs/design/). This is an offline fixture prototype, not a monitoring service or a release. No real alerts, network access, LLM calls or production inventory collection occur.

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
[spools.receipts]
path = "spool/receipts"
producers = ["notify"]
[urgency]
urgent_sources = ["ubuntu-fixture"]
[sources.ubuntu-fixture]          # the only trusted source; synthetic local input
authority = { vendor = "ubuntu", provenance = ["distro_archive"] }
trust = "fixture"
[delivery]
path = "spool/delivery"
routes = { P0 = ["page"], P1 = ["digest"] }
[reports]
path = "reports"
TOML
cat > "$dir/notify.toml" <<'TOML'
[delivery]
path = "spool/delivery"
producers = ["core"]
[receipts]
path = "spool/receipts"
[journal]
path = "notify/journal.db"
[channels.page]
provider = "fake"
[channels.digest]
provider = "fake"
TOML
core() { python3 -m vulnmon.correlatord.cli --db "$dir/state.db" --config "$dir/core.toml" "$@"; }
notify() { python3 -m vulnmon.notifyd.cli --config "$dir/notify.toml" "$@"; }
v() { python3 -m vulnmon.cli --config "$dir/core.toml" --reports "$dir/reports" "$@"; }
core init --create-spools                           # migrate; dev: create spools (single UID)
v ingest-inventory tests/fixtures/inventory.json    # publishes into the inventory spool
v ingest-advisory tests/fixtures/advisory.json      # publishes into the intelligence spool
core run        # intake, correlation, export of the P0 page to the delivery spool, report
notify run      # fake provider delivers; receipt published to the receipt spool
core run        # receipt imported: delivery 'delivered'
core report     # (reports are also exported by `run` when due)
v findings      # every read comes from reports/latest.json, never from the database
v deliveries
v events
v status
python3 -m unittest discover -s tests -v
```

`ingest-*` only publish into the spools (producer `vulnctl-dev`, message ID derived from the payload hash, so a repeat is idempotent). The core consumes them in `run`, the single ingestion path. `vulnmon-core --db … --config … init|run|enqueue-reconcile|maintain|report` and `vulnmon-notify --config … run` are the scheduled entry points; [config/core.example.toml](config/core.example.toml) and [config/notify.example.toml](config/notify.example.toml) document every setting. `vulnctl` never opens the database: `status`, `findings`, `events` and `deliveries` read the latest report snapshot and show its age.

### Ubuntu test container

Non-Ubuntu hosts lack `dpkg` and `python3-apt`, so Debian-matching tests are skipped there. Run the suite in an Ubuntu 24.04 container (system Python 3.12, dpkg, python3-apt) matching CI; podman is preferred, docker is used as a fallback. The checkout is mounted read-only and the container has no network.

```sh
contrib/dev/test-ubuntu.sh                       # full unittest discovery
contrib/dev/test-ubuntu.sh python3 -m unittest tests.test_core -v
contrib/dev/test-crossuid.sh                     # producer and consumer as separate UIDs
```

`test-crossuid.sh` runs the container as root only to create two users and the [protocol layout](contracts/protocol.md#layout-and-permissions); every spool and core operation then runs as its own unprivileged user. `tests/test_crash.py` kills child processes with `SIGKILL` at each protocol point and checks recovery in a new process (process crashes, not power loss).

The synthetic fixture describes an affected fictional Ubuntu package with a provisional P0. A fixed build is not a production-verified remediation. CLI JSON output is a development interface. Delivery uses only `FakeProvider`: no real page is ever sent.

## Architectural boundaries

| Requirement | First slice | Deferred |
|---|---|---|
| DB-01 | Exclusive advisory lock held for one bounded unit of work (fresh connection per unit, bounded lock wait) | Core UID and command spool; reads move to exported snapshots |
| DB-02 | Urgent/normal/bulk classes from trusted `core.toml` only; one scheduler (`run`) re-selects work before every step with an 8:1 / 4:1 service ratio and max wait (300 s normal, 1800 s bulk); execution budget; staging and correlation batches each one lock unit; evaluation with no lock held | Latency instrumentation, backpressure on spool admission, urgent look-ahead classification |
| DB-03 | Snapshot generations staged resumably (`staged_through`) from the spool; atomic activation + receipt + generation job; activation refused (`superseded`) if a newer revision won; targeted advisory/generation jobs plus resumable daily `reconcile`; per-item dependency fingerprints (generation, advisory heads) revalidated at commit | Delta protocol, authoritative coverage validation, new-exposure assessment while staging, finding lifecycle for removed components |
| DB-04 | WAL/FULL, foreign keys, timeout, paginated output | Concurrent bounded read-only transactions, checkpoint metrics, independent watchdog, backup/restore |
| DB-05 | Explicit domain persistence interface; ordered transactional migrations applied only by `init` | Alternative backend |

Every CLI command, including reads, takes the exclusive lock for each bounded unit of work. Between units it closes the connection and releases the lock, so a long ingestion or correlation run lets other core invocations interleave. Lock contention is retried for up to 5 seconds, then reported as an explicit, retryable `LockTimeout`. Only the core opens the database: `vulnctl` reads report snapshots, and report export itself reads one consistent WAL snapshot on a read-only connection without the writer lock (step 5, owner decision). Do not run this on shared filesystems, and do not access the database with external writers.

`vulnmon-core init` creates or migrates the database. Every other command refuses a schema version that does not match the code.

## Contract semantics

- Full snapshots only, scoped by producer and scope, with monotonically increasing revision and immutable snapshot ID. A complete snapshot's component list is the producer's assertion of coverage, not independently verified coverage. Incomplete snapshots are recorded but never activated. Identical retries are idempotent; interrupted staging can be retried with identical input. No inventory generator is included.
- Component instance IDs are stable within asset and producer/scope; they must not incorporate versions. Source package names are used for Debian package matching when supplied.
- Advisory source, advisory ID and revision identify an immutable normalized revision. The fixture producer supplies a stable vulnerability ID. Multi-vulnerability advisories, aliases, raw evidence and source checkpoints are deferred.
- A source is trusted only if it is listed in `[sources]` of `core.toml`, and only for builds of its configured distribution vendor (`authority`). `ubuntu-fixture` with `trust = "fixture"` is synthetic local input; never grant that authority to remote content. Versions are compared with `apt_pkg` (python3-apt), falling back to `dpkg --compare-versions`; the comparator and the trust level are recorded in each decision's evidence. The normalized affected claim asserts all builds in the given release/architecture and version range are affected; absent lower bound means no lower bound, absent fixed version means no known upper bound. Unrecognized sources, unmatched release/origin/architecture, invalid versions and conflicting claims return unknown.
- Manual boundary validation implements the current fixture subset; JSON Schemas describe the wire shape and are not independently executed at runtime. Source-specific semantics and duplicate checks are additional constraints.
- Policy fixture-policy-v1 is deliberately illustrative, not the approved organizational severity policy. Unknown findings remain visible, and a plausible emergency can receive P0. No SLA clocks or verified closure are implemented.
- Every spool message is settled by exactly one ingestion receipt (`accepted`, `duplicate`, `superseded` or `rejected`) committed with its effects and job; the message is acknowledged only afterwards. A replay is a no-op; the same message ID with different content, invalid manifests and rejected payloads are quarantined with an alert (`alerts` table, shown by `status`). Late revisions are `superseded`, acknowledged and alerted, not quarantined. Changing an advisory's vulnerability ID or package is rejected.
- A new advisory head enqueues an `advisory` job over its package (coalesced into an unstarted job for the same target); an activation enqueues a `generation` job over that generation and supersedes the replaced generation's job; `enqueue-reconcile` queues the daily full pass. Each candidate carries a dependency fingerprint; a commit writes items in order up to the first whose fingerprint changed and leaves the cursor before it, so the job re-reads it against current inputs. Unrelated inputs never discard work. The former global epoch survives only as an audit `input_seq`.
- A finding is `stale` when its latest decision's fingerprint no longer matches current inputs. Stale findings remain visible, never silently disappear or become verified closed. Removal/disposition, retention and source precedence are deferred.
- Decisions and outbox events commit with finding updates; an interrupted batch rolls back with its cursor. A job whose evaluation fails 5 times becomes `failed` with an alert. Each new outbox event is routed by priority in the same transaction (P0 → `page`, urgent; P1 → `digest`, normal; lower: report only); the core exports an envelope per attempt, the notify worker delivers it and returns receipts, and the core retries failed, ambiguous or timed-out attempts with backoff up to `max_attempts`. Delivery is at least once; no claim of exactly-once external delivery. See [docs/design/step5-delivery-reporting.md](docs/design/step5-delivery-reporting.md).

## Spool protocol (v0.3 reconciliation, steps 1, 4 and 4.1)

`vulnmon.common.spool` implements the durable filesystem hand-off of architecture v0.3 §9.3. Protocol v2 (step 4) replaces the v1 hard-link acknowledgement, which failed across UIDs under `protected_hardlinks`. The consumer now claims by `rename()`. Since v2.1 (step 4.1, review R-10/R-11) its first read writes a durable consumer-owned copy of the bytes and drops the producer's inode before validation and commit, and that copy is archived by hard link, named by the hash of the exact bytes, which the ingestion receipt also records. The exact behaviour is specified in [contracts/protocol.md](contracts/protocol.md) and the envelope in [contracts/manifest.schema.json](contracts/manifest.schema.json). It covers:

- no-clobber publication with file and directory sync;
- idempotent retries;
- bounded strict reading that rejects symlinks;
- strict UTF-8 JSON, rejecting non-finite numbers, huge integers and deep nesting;
- claim before processing, and archive only after commit;
- bounded scanning and a claim window;
- quarantine bounded by files and bytes, with maintenance;
- advisory quotas with an urgent reserve.

`tests/test_spool.py` injects crashes and `ENOSPC` at every protocol step. `tests/test_crash.py` repeats the key points with real `SIGKILL`, and `tests/test_crossuid.py` uses separate UIDs (a required CI job, `crossuid`; with `VULNMON_CROSSUID=1` an unmet prerequisite fails instead of skipping). The delivery receipt payload contract is `vulnmon.common.receipts` ([contracts/receipt.schema.json](contracts/receipt.schema.json)).

Since step 3 the core consumes the intelligence and inventory spools (`vulnmon.correlatord.intake`). Since step 5 it also produces the delivery spool and consumes the receipt spool; the delivery envelope contract is `vulnmon.common.delivery` ([contracts/delivery.schema.json](contracts/delivery.schema.json)).

## Next increments (v0.3 reconciliation)

Done:
- **Step 0:** Ubuntu test container.
- **Step 1:** spool protocol.
- **Step 2:** per-unit writer lock and migrations.
- **Step 3:** targeted jobs, work classes, spool intake with receipts.
- **Step 4:** spool protocol v2, covering external review items R-01–R-04, R-08 and R-09.
- **Step 4.1:** consumer-owned evidence before commit, verified and synced archives, mandatory cross-UID CI (review 02: R-10, R-11, R-17).
- **Step 5:** delivery routing and export, `vulnmon-notify` with a fake provider and private journal, receipt import with retry and timeouts, report snapshots; `vulnctl` no longer opens the database.

Next:
1. **Step 6: contracts v2.**
   - coverage per capability;
   - provenance and fix availability;
   - positive observations from incomplete inventory (review R-06);
   - evidence scope kept separate from applicability (review R-07);
   - an `apt_pkg` matcher with a `dpkg` differential fallback.
2. **Architecture stage 3:**
   - isolated fetch and parse identities and real source adapters (Ubuntu USN/OSV, Composer OSV, KEV);
   - deterministic early warning;
   - paging with acknowledgement and escalation;
   - the independent watchdog and heartbeat;
   - systemd units with the spool ownership of [contracts/protocol.md](contracts/protocol.md);
   - replay and fault-injection gates.

The execution model remains the v0.3 one: short-lived core invocations from timers or path units, communicating only through durable spools, and an exclusive core UID that owns the database. No resident daemon or IPC service is planned without a separate justification.

Reserved modules are intentionally importable packages with no runtime behaviour. Web UI and external inventory production remain outside these increments.
