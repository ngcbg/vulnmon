# Step 4 design note: spool hardening (claim protocol v2)

**Status:** approved by the owner on 2026-11-30 and implemented on `feature/spool-hardening`. Answers to §8: (1) the consumer is a member of the producer's group; (2) producers may withdraw their own pending entries, which is accepted and documented; (3) the proposed defaults stand; (4) the two-UID test runs only in the container script (`contrib/dev/test-crossuid.sh`), not in GitHub CI. §9 lists the implementation notes.
**Addresses:** the external implementation review of `13c994f` (`VULNMON-IMPLEMENTATION-REVIEW.md`), items R-01, R-02, R-03, R-04, R-08 and R-09.
**Base:** `feature/job-model` (step 3). This branch is `feature/spool-hardening`, stacked on it.
**Implements:** ARCHITECTURE.md v0.3 §9.3, consumer side, across separate identities.

## 1. Problems (verified 2026-11-30)

| ID | Problem | How it was verified |
|---|---|---|
| R-01 | Acknowledgement hard-links a **producer-owned** file. With `fs.protected_hardlinks=1` (the Ubuntu default), a consumer with a different UID gets `EPERM`. Under step 3 the receipt is committed but the message never leaves `new/`. | Reproduced: Ubuntu 24.04 container, two UIDs. |
| R-02 | Acknowledgement checks inode and hash, *then* links and unlinks **by name**. A replacement published in between is removed unprocessed. Also, `done/` keeps the producer's inode, so the archived bytes are not the consumer's. | Code inspection. |
| R-03 | `1e999` parses as `inf`, and UTF-16 input is accepted. A 5,000-digit integer raises a plain `ValueError`. That error escapes `InvalidMessage`, so step 3 retries and skips such a message instead of quarantining it. | Reproduced. |
| R-04 | `scan()` lists and sorts the whole of `new/`, and step 3 calls it before every scheduler step. The quarantine limit counts entries only, not bytes or reason records. | Code inspection. |
| R-08 | Crash tests raise Python exceptions, so `finally` blocks still run. Nothing tests two separate UIDs. | Code inspection. |
| R-09 | The "Next increment" section in `DEVELOPMENT.md` still describes v0.2. | Code inspection. |

## 2. Directory layout and permissions (normative)

```text
<spool>/                 root:root         0755   neither party can rename subdirectories
    tmp/                 producer:pgroup   0700   producer only
    new/                 consumer:pgroup   1770   sticky; producer creates, consumer claims
    claim/               consumer:consumer 0700   consumer-private, in-flight messages
    done/                consumer:consumer 0700   consumer-owned archive (0750 + audit group optional)
    quarantine/          consumer:consumer 0700   consumer-private
```

- The **consumer UID is a member of `pgroup`**, so it can read the producer's `0640` files. The producer is not a member of the consumer's group.
- All five directories are on **one filesystem**. `tmp/ → new/` uses `link()`; `new/ → claim/` uses `rename()`.

**What this permits and denies.** Verified in the container with two UIDs, `protected_hardlinks=1` and `protected_regular=1`:

| Operation | Result |
|---|---|
| Producer: create in `tmp/`, `link()` into `new/`, list `new/` (quota checks) | allowed |
| Producer: unlink **its own** entry in `new/` | allowed. POSIX cannot grant "create but not delete" for one's own files. A producer could withhold a message anyway, so this is accepted and documented. |
| Producer: remove an entry it does not own; access `claim/`, `done/` or `quarantine/` | denied |
| Consumer: `rename()` an entry from `new/` into `claim/` | allowed. The consumer owns the sticky `new/`, and `rename()` is not subject to `protected_hardlinks`. |
| Consumer: `link()` a producer file (the v1 acknowledgement) | **denied (R-01)** |

The library checks this at runtime:
- **Consumer side:** `claim/`, `done/` and `quarantine/` are owned by the effective UID, and no group or other user can write to them. `new/` must not be world-writable.
- **Producer side:** `tmp/` is owned by the effective UID.

These checks guard against misconfiguration. Deployment (step 5+ systemd work) sets the real ownership. `ensure()` creates the same layout for development and tests.

## 3. Protocol v2

### 3.1 Publication (producer): unchanged

Steps:
1. Write the file in `tmp/` with `O_EXCL`.
2. `fsync()` the file.
3. `link()` it into `new/`; this never overwrites.
4. `fsync()` `new/`.
5. Unlink the file from `tmp/`.

An identical retry is idempotent, and a conflicting one raises `SpoolConflict`. The manifest envelope (`schema_version: 1`) does not change. Only the consumer side and the layout change, so `contracts/protocol.md` becomes **protocol v2**.

### 3.2 Consumption (consumer)

```text
new/<id>.json --rename--> claim/<id>.<ns>.<rand>.claim --private copy--> validate
     --> commit receipt + effects (core DB)
     --> write done/<id>.<sha16>.json from the PRIVATE bytes (O_EXCL, fsync file + dir)
     --> unlink claim, fsync claim/
```

1. **Claim.**
   - `rename()` the entry from `new/` into `claim/` under a **unique** claim name. A unique name is needed because `rename()` would overwrite an existing name.
   - Then `fsync()` `claim/`, then `new/`.
   - Every kind of entry is claimed, including bad names, symlinks and non-regular files, so they can be quarantined from `claim/`. An entry with an invalid name gets the claim name `invalid-<hash16>…`, and the original name goes into the reason record.
   - Once claimed, the name in `new/` is free. A replacement published under the same name is a **new pending entry**; acknowledging the claim never touches it. That closes R-02's loss sequence.
2. **Read** from `claim/` into a bounded private copy, with the same checks as v1:
   - `O_NOFOLLOW`;
   - regular file;
   - at most 2 links, because the producer may not yet have unlinked its `tmp/` name;
   - optional owner UID check;
   - size limit.

   **All later decisions use only the private bytes.** The copy is taken in memory, so a producer holding a descriptor can't affect what was validated.
3. **Commit:** unchanged from step 3. The receipt and the effects commit in one transaction.
4. **Archive** (this replaces acknowledgement). The archive holds a **new consumer-owned file**:
   1. Write the private bytes to `done/.<id>.<rand>.tmp`, `fsync`.
   2. `link()` it to `done/<id>.<sha16>.json`. This is the consumer's own file, so protected hard links allow it. If that name already exists with the same bytes, the earlier archive is complete.
   3. `fsync(done/)`.
   4. Unlink the claim, then `fsync(claim/)`.

   The archive therefore holds **exactly the accepted bytes**, independent of the producer's inode.
5. **Recovery.** Each run processes leftover claims first, oldest first.
   - The ingestion receipt turns a committed claim into archive-and-clean-up with no new effects.
   - If the claimed bytes changed since the commit (the producer wrote through a retained descriptor), the receipt hash no longer matches. The claim is then quarantined with an alert, never silently accepted.

**Crash table.** A process-kill test covers each row (§5).

| Killed after | State | Recovery |
|---|---|---|
| Publication link, before `fsync(new/)` | Entry may or may not survive | The producer retries idempotently |
| Claim rename | Entry in `claim/`, nothing committed | Leftover claims are processed first |
| Commit | Receipt committed, claim present | Replay: receipt found, archive, clean up |
| Archive written, claim not unlinked | Both present | Archive name already exists with the same bytes, so only the claim is cleaned up |
| Claim unlinked, before `fsync(claim/)` | The claim may reappear after power loss (not tested here) | Same as the row above |

### 3.3 Quarantine (R-04)

- **Order:**
  1. Rename the claimed entry into `quarantine/<name>.<ns>.<rand>`.
  2. Write `<that>.reason.json`.
  3. `fsync` both directories.

  If the process dies between steps 1 and 2, an entry has no reason record. Maintenance adds `{"reason": "interrupted quarantine"}`. A leftover reason record without its entry cannot occur in this order. Any found anyway are counted and removed after a grace period.
- **Limits:** `max_quarantine_files` and `max_quarantine_bytes` count entries **and** reason records. When the limit is reached, raise `SpoolFull`: the entry stays in `claim/`, is skipped for the run and raises an alert. It does not loop, and it does not use urgent capacity in `new/`.
- **Mutability:** a quarantined entry is still the producer's inode. It is forensic material, never authoritative. Its reason record carries the SHA-256 of the private copy whenever one was read.

### 3.4 Bounded scanning (R-04)

- **`scan(limit, max_examine=10_000)`** iterates `os.scandir` and keeps only the `limit` oldest entries in a heap. Memory stays proportional to `limit`.
- **Very large backlogs:** past `max_examine` entries, the scan stops and the result is "oldest among the entries examined". It reports `truncated=True`, and status shows that as a backlog alarm.
- **Claim window:** the core no longer scans `new/` on every scheduler step. Each spool keeps up to `claim_window` claims (default 32). The scheduler looks at `claim/`, which is small. `new/` is scanned only to refill the window, when it drops below half full. Claimed entries keep their file `mtime`, so ages and FIFO order are kept.
- **Trade-off:** a claimed message is "in flight". Its effects come only from the core, so claiming early changes no semantics, only order within the window.

## 4. Strict JSON (R-03)

`contracts.loads` is changed to:
- **Encoding:** decode as **UTF-8 only**, strictly, and reject a BOM. UTF-16 and UTF-32 are refused.
- **Floats:** `parse_float` rejects non-finite results such as `1e999`. `parse_constant` already rejects `NaN` and `Infinity` literals.
- **Integers:** `parse_int` rejects literals over 64 digits before conversion, so the interpreter's 4,300-digit limit is never reached.
- **Nesting:** an explicit maximum depth of **32**, checked iteratively after parsing. `RecursionError` during parsing is still caught.
- **Errors:** every `ValueError`, `UnicodeError` or `RecursionError` from decoding, parsing or canonical serialization becomes `ContractError`. The spool turns that into `InvalidMessage`, so the message is quarantined, never retried.

Valid manifests and their canonical hashes do not change. A test pins the fixtures' hashes.

## 5. Tests (R-08)

**Kept:** the deterministic exception injection (17 spool tests and the step 3 intake tests). They are updated for the claim protocol.

**New, separate UIDs** (`tests/test_crossuid.py`):
- **Setup:** the test runs as root, creates `vmprod` and `vmcons` plus a group, builds the §2 layout, and drives the producer and the consumer as **separate processes via `runuser`**.
- **Checks:**
  - publish, claim, commit, archive and recover complete under the Ubuntu defaults for `protected_hardlinks` and `protected_regular`;
  - the producer cannot read or alter `claim/`, `done/` or `quarantine/`;
  - a replacement published after a claim stays pending;
  - mutating the claimed inode after the private copy does not change the archived bytes.
- **Where it runs:** `contrib/dev/test-crossuid.sh` (the container as root) and a new CI step under `sudo` on the ephemeral runner. It is skipped when not root.

**New, real crashes** (`tests/test_crash.py`):
- **Setup:** a child process runs publish, or the core `run`, with a test-only fault hook that sends itself **`SIGKILL`** at a named point. The hook lives in the test's child script, not in production code. Points: after publication link, after claim, after DB commit, after archive write, after claim unlink.
- **Check:** a new process then recovers. Every message ends with exactly one receipt and one set of effects; nothing acknowledged is lost; nothing is left in `claim/`.
- **Limit:** this tests process crashes, not power loss (see review R-08). Power-loss durability is validated on the target VM later.

## 6. Code impact

| Area | Change |
|---|---|
| `common/spool.py` | `claim()`, `read_claim()`, `archive()` (replaces `acknowledge`), `recover_claims()`, bounded `scan()`, quarantine from `claim/` with byte and file limits, `maintain()` (orphan records, tmp cleanup), ownership checks by role. `Message` keeps the private `raw` bytes. |
| `common/contracts.py` | The strict `loads` from §4; `canonical` and `digest` errors become `ContractError`. |
| `correlatord/intake.py` | Works on claims: refill the window, process claims oldest first, `archive` instead of `_ack`. The staging cache is keyed by claim name. |
| `correlatord/config.py` | Optional per spool: `claim_window`, `max_quarantine_files`, `max_quarantine_bytes`. |
| `contracts/protocol.md` | Rewritten as protocol v2: layout and permissions table, crash table, known limits. |
| `DEVELOPMENT.md` (R-09) | Replace "Next increment" with the v0.3 plan: steps 5–6 and stage 3; no resident daemon or IPC. |
| CI | Unchanged. Owner decision: the two-UID test runs only via `contrib/dev/test-crossuid.sh`. |

**No DB migration.** Receipts already dedupe by `(spool, message_id, content_sha256)`.

## 7. Non-goals

- Atomic quotas. Hard limits still come from filesystem quotas or separate mounts at deployment.
- Blob references for payloads larger than the inline limit.
- systemd units.
- Power-loss testing.
- Changes to the manifest envelope.

## 8. Open questions for the owner

1. **Consumer in the producer's group** (needed to read `0640` files). The alternative is producer files at `0644` with `new/` closed to others. The proposal is group membership.
2. **Producer may delete its own pending entries.** This is inherent to POSIX and is the same capability as not publishing. Accept and document?
3. **Defaults:** `claim_window = 32`, `max_examine = 10_000`, quarantine limit 1,000 files / 256 MiB, JSON maximum depth 32, integer literals up to 64 digits.
4. **CI two-UID step:** run it with `sudo` on the GitHub runner (it creates throwaway users there), or only in the container script?

## 9. Implementation notes (2026-11-30)

- **No change was needed to make the two-UID tests pass.** All five passed on the first run. They prove the consumer **cannot** hard-link producer files (the premise of R-01), so the test would detect a regression to v1 acknowledgement.
- **Deterministic crash points** have new names: `claim.renamed`, `archive.written`, `archive.linked`, `archive.claim_unlinked`, `quarantine.moved` and `quarantine.reason_written`. They replace the `ack.*` points. `tests/test_crash.py` adds two `SIGKILL` points that sit outside the spool library:
  - `stage.committed`: after an inventory staging batch commits;
  - `core.committed`: after the receipt commits, before the archive.
- **`vulnmon-core maintain`** runs `Spool.maintain()` for each configured spool. It is meant for a daily timer. It is not part of `run`, because it lists `done/`.
- **`Spool.acknowledge()` is removed**, replaced by `archive()`. `read()` accepts only claimed entries.
