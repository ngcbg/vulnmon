# Step 4.1 design note: consumer-owned evidence, archive durability and the cross-UID CI gate

**Status:** approved by the owner on 2026-12-01, including both §12 proposals (privatize everything that passes the bounded read; add `raw_sha256` to the receipt). Implemented on `feature/spool-evidence`; §13 lists the implementation notes.
**Addresses:** implementation review 02 (`VULNMON-IMPLEMENTATION-REVIEW-02.md`, reviewing `b7286f6`): R-10, R-11, R-17, the `invalid-` prefix collision (§6), and the stale step references in `DEVELOPMENT.md` (R-09 residue).
**Base:** `main` @ `b7286f6`. Branch: `feature/spool-evidence`. Step 5 (`feature/delivery-reporting`) is rebased onto this step afterwards.
**Owner decisions already made (2026-12-01):** do step 4.1 before step 5; the cross-UID tests become a **mandatory CI job**, which reverses the step 4 decision to run them only in the container script.

## 1. Problems (checked against the code, 2026-12-01)

| ID | Problem | Effect |
|---|---|---|
| R-11 | After `claim()`, the file in `claim/` is still the **producer's inode**. A producer that kept a writable descriptor open can change it after validation. The private copy exists only in memory. If the consumer crashes between the DB commit and the archive, recovery re-reads the changed bytes. | The DB stays correct: the receipt hash, and the `payload_hash` check when staging resumes, detect the change and the entry is quarantined. But **the exact accepted bytes are lost**, which breaks audit and replay. |
| R-10 | `archive()` treats an existing `done/` name as proof of completion. It skips the content check and `fsync(done/)`, then removes the claim. The archive name uses the **payload** hash, not the hash of the raw bytes. | A crash after the archive link, followed by recovery and a power loss, can lose both the archive name and the claim. An existing archive is never shown to hold the accepted bytes. |
| R-17 | CI skips the 5 cross-UID tests. They pass in the container (run by Claude on 2026-12-01: 5/5), but nothing enforces them. | A regression of the trust boundary would merge with a green CI. |
| §6 | Invalid claim names use the prefix `invalid-`, which is also a valid message ID prefix. | A genuine message `invalid-x` is treated as invalid and quarantined. |
| R-09 | `DEVELOPMENT.md` still says reads and delivery are replaced "in step 4" (lines 59, 74, 91). | Misleading roadmap. |

## 2. Invariant

**No accepted evidence depends on a producer-owned inode.** Before anything is committed, the consumer holds a durable copy of the exact bytes that it validated, in a file it owns. Commit, staging recovery, archive and quarantine all use that copy.

## 3. Protocol change: privatize before validation

`Spool.read()` gains one step between the bounded read and validation. The claimed name gets a second suffix:

```text
claim/<stem>.<ns>.<rand>.claim      producer's inode, as moved by claim()      (unchanged)
claim/<stem>.<ns>.<rand>.private    consumer-owned copy of the bytes read       (new)
```

`read(entry)` on a `.claim` entry:

1. Do the bounded read with the existing checks: regular file, link count, owner UID and size. A failure here quarantines the **original** claim, as today. There is no complete copy to make.
2. Write the bytes to `claim/.<claimname>.tmp` (`O_EXCL`, mode `0600`), `fsync` the file, `rename()` it to `<claimname-base>.private`, then `fsync(claim/)`.
3. `unlink` the `.claim` file, then `fsync(claim/)`. The producer's inode leaves the consumer's directories. A descriptor the producer still holds now points at an unlinked file.
4. Parse and validate from memory, as today. The returned `Message.name` is the `.private` name, and `Message.raw_sha256` is the hash of those exact bytes.

`read(entry)` on a `.private` entry (recovery): read it with stricter checks, namely owner = effective UID and link count 1, then validate.

**Recovery rules** (`claims()` and intake):
- If both `.claim` and `.private` exist for the same claim base, the `.private` wins and the `.claim` is unlinked. This happens after a crash between steps 2 and 3. The private copy holds the bytes that were read, and nothing was committed from them yet.
- A leftover `claim/.*.tmp` (crash during step 2) is removed by `maintain()` after the existing grace period.

**Failures.** `ENOSPC`, `EDQUOT` or a sync error during step 2 raise `SpoolError`. The `.claim` stays, nothing is committed, and the scheduler counts the failure as transient, as it does today. This satisfies the review check that "disk-full before durable private publication prevents acceptance".

**Cost.** One extra file write plus two directory syncs per message. Transiently, a message's bytes are in `claim/` twice; this is noted for R-16 sizing.

**Why privatize before validation, not only after acceptance:** the evidence for a rejection is also worth keeping exactly. Quarantine then moves the consumer's copy, so quarantined material is no longer the producer's mutable inode either. The only exception is entries rejected in step 1, which are moved as they are.

## 4. Archive change (R-10)

```text
done/<message_id>.<raw_sha256[:16]>.json
```

The archive name is now keyed by the **raw** bytes' hash, not the payload hash.

1. `link()` the `.private` file to the archive name. Both directories are consumer-owned on the same filesystem, so `protected_hardlinks` does not apply. No more temporary file in `done/`.
2. If the name already exists, read it bounded and compare its full SHA-256 with `message.raw_sha256`. If they differ, raise `SpoolConflict`: the claim stays, and the caller alerts and skips it. **An existing archive no longer counts as success without this check.**
3. `fsync(done/)`, **on both paths**.
4. `unlink` the `.private` file, then `fsync(claim/)`.

A sync failure at step 3 leaves the private claim in place, so the next run retries.

## 5. Linking the receipt to the exact bytes (migration 0003)

`ingestion_receipts` gets `raw_sha256 TEXT`: the hash of the private bytes that were accepted, written in the same transaction as the receipt. Rows from before the migration get `NULL`. Together with `message_id`, this names the archive file, so an audit can go from a receipt to the exact accepted bytes.

A replay with the same identity (`message_id`, kind, producer, payload hash) but different raw bytes, for example a different `created_at`, is still a duplicate. It is archived under its own raw-hash name; the receipt keeps the first accepted hash.

This shifts the step 5 migration to 0004.

## 6. Invalid-name prefix (§6)

`INVALID_PREFIX` becomes `_invalid-`. `MESSAGE_ID` must start with an alphanumeric character, so no valid ID can collide with it. A claim left by an older version with the `invalid-` prefix is still recognised: its stem does not match the manifest's `message_id`, so it goes to quarantine, as today.

## 7. Intake changes

- **Staging cache:** keyed by the message's private name instead of the `.claim` entry name and mtime, since `read()` renames the entry. Resuming after a crash reads the `.private` file, so it gets the same bytes. The `payload_hash` check stays as a second line of defense.
- **Receipt replay:** a committed receipt with a `.private` claim is archived from the private copy. This is the R-11 recovery path, and it no longer leads to a quarantine.

## 8. CI gate (R-17)

- A new job `crossuid` in `.github/workflows/tests.yml` (Ubuntu 24.04 runner) runs `contrib/dev/test-crossuid.sh`. The runner builds the dev image (network allowed during the build) and runs the tests with `--network=none`, as root inside the container only to create the test users.
- **Skips become failures:** when `VULNMON_CROSSUID=1` is set, `tests/test_crossuid.py` fails in `setUpClass` if root or `runuser` is missing, instead of skipping. The default suite, which doesn't set the variable, still skips them.
- **Making the job required** is a GitHub setting the owner applies once: *Settings → Branches → branch protection rule for `main` → Require status checks → `crossuid`* (and `unittest`).

## 9. Tests

New or changed:

- **Producer changes an open file (R-11):** the producer keeps a writable descriptor and overwrites the file after `read()`. The archived bytes and `raw_sha256` are the validated ones. This runs in-process and cross-UID.
- **`SIGKILL` crash points (`test_crash.py`):** `privatize.written`, `privatize.renamed`, `privatize.claim_unlinked`, `archive.linked`, `archive.dir_synced`, and the existing `core.committed`. In each case, recovery ends with one receipt, one set of effects, an archive whose SHA-256 equals the receipt's `raw_sha256`, and an empty `claim/`.
- **Crash after commit, then the producer mutates the bytes:** recovery archives the accepted bytes; no quarantine.
- **Archive conflict:** a pre-existing `done/` file with the right name and wrong bytes raises `SpoolConflict`, and the claim stays.
- **`ENOSPC` while privatizing:** nothing is committed and the `.claim` remains.
- **Message ID `invalid-x`** is accepted.
- **Cross-UID:** the five existing tests, plus the mutation test above. They are mandatory in CI.

## 10. Code impact

| Area | Change |
|---|---|
| `common/spool.py` | `read()` privatizes; `.private` claims; recovery rule in `claims()`; `archive()` per §4; `maintain()` removes stale `claim/.*.tmp`; `_invalid-` prefix; new fault points |
| `correlatord/intake.py` | Staging cache key; archive from the private message |
| `correlatord/persistence` | Migration `0003_receipt_raw_hash.sql`; `raw_sha256` written with the receipt |
| `contracts/protocol.md` | Protocol v2.1: privatize step, archive naming, crash table rows |
| `tests/` | §9 |
| `.github/workflows/tests.yml` | `crossuid` job |
| `DEVELOPMENT.md` | Fix the stale step references |

## 11. Non-goals

- The review's other items: R-12 and R-13 (scheduler fairness, before live feeds), R-14 and R-15 (step 6), R-16 (before deployment).
- The `spool.py` and `sqlite.py` file split (review §6). It is optional and best done when step 5 adds the delivery code.
- Power-loss testing (target VM, later).

## 12. Open questions for the owner

1. **Privatize everything that passes the bounded read, including messages later rejected** (so quarantine holds consumer-owned bytes)? The alternative is privatizing only valid messages, which is slightly cheaper but leaves rejected evidence mutable. The proposal is to privatize everything.
2. **Add `raw_sha256` to the receipt now (migration 0003)**, or leave the archive name as the only link between a receipt and its bytes? The proposal is the column.

## 13. Implementation notes (2026-12-01)

- **Claim key.** The scheduler's transient-failure counter, the intake skip set and the staging cache are keyed by `claim_base()` (the claim name without `.claim` / `.private`), because a claim changes its name when it is privatized.
- **Reading a `.private` claim** also removes a leftover `.claim` sibling, so recovery from a crash after the privatize link never leaves two claims for one message. `claims()` lists only the private one.
- **`stats().claimed`** ignores temporary files in `claim/`; `maintain()` reports `claim_tmp_removed`.
- **Quarantine** given a `.claim` name moves the private copy when one exists and removes the leftover `.claim`. So callers keep passing the entry they scanned.
- **The private file keeps the publication mtime** (`futimens` before `fsync`), so queue age, oldest-first order and `Message.published_ns` do not change when a claim is privatized.
- **Fault points:** `privatize.written`, `privatize.linked`, `privatize.claim_unlinked`, `archive.linked`, `archive.dir_synced`, `archive.claim_unlinked`. `archive.written` is gone (no more data write in `done/`).
- **Results:** 92 tests on Ubuntu 24.04 (6 skipped there: the cross-UID suite, run separately); `contrib/dev/test-crossuid.sh`: 6/6. With `VULNMON_CROSSUID=1` and no root, the suite errors instead of skipping (checked).
