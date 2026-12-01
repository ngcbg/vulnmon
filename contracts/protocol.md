# Filesystem spool protocol v2.1

Implements architecture v0.3 §9.3–9.4. Reference implementation: `vulnmon.common.spool`. Design and rationale: [docs/design/step4-spool-hardening.md](../docs/design/step4-spool-hardening.md) (v2) and [docs/design/step4.1-spool-evidence.md](../docs/design/step4.1-spool-evidence.md) (v2.1). This document describes the hand-off mechanism; it does not by itself make any producer's data trustworthy.

**v2 vs v1.** The manifest envelope (`schema_version: 1`) and publication are unchanged. Consumption changed. v1 acknowledged by hard-linking the producer's file into `done/`. Under `fs.protected_hardlinks=1` that fails across UIDs, and it left a check-then-act window. v2 claims by `rename()` and archives a consumer-owned copy of the accepted bytes.

**v2.1 vs v2.** Same envelope, publication and layout. v2 kept the validated copy only in memory, so the claim stayed the producer's inode until the archive: a producer holding a descriptor could change it, and a consumer crash between commit and archive lost the exact accepted bytes (review R-11). v2.1 makes the copy durable and consumer-owned **before validation and commit**, and the archive is verified and synced on every path (R-10). **Invariant: no accepted evidence depends on a producer-owned inode.**

## Layout and permissions

Each spool carries **one direction between one producer identity and one consumer identity** (e.g. inventory intake → core, notify → core). A single shared writable spool is not acceptable. All subdirectories are on one filesystem.

```text
<spool>/                 root:root         0755
    tmp/                 producer:pgroup   0700   producer-private temporary files
    new/                 consumer:pgroup   1770   published manifests (sticky)
    claim/               consumer:consumer 0700   claimed, in flight
    done/                consumer:consumer 0700   consumer-owned archive (0750 + audit group optional)
    quarantine/          consumer:consumer 0700   rejected entries + <name>.reason.json
```

- The consumer UID is a member of `pgroup`, so it can read the producer's `0640` files. The producer is not a member of the consumer's group.
- Producer files are created with mode `0640`.
- The consumer owns the sticky `new/`. So the producer can create entries and remove **only its own**, and the consumer can claim any entry.
- A producer can always withdraw its own pending message. POSIX cannot grant create-without-delete for one's own files. The owner accepted this: it is the same capability as not publishing.
- The library refuses world-writable spool directories and symlinked subdirectories. It also checks ownership by role:
  - `tmp/` must be owned by the effective UID of the publisher;
  - `claim/`, `done/` and `quarantine/` must be owned by the consumer;
  - none of these may be group- or other-writable.
- The path leading up to `<spool>` must be trusted.
- `Spool.ensure()` creates this layout with these modes for single-UID development. Deployment sets the real owners.

Verified under Ubuntu 24.04 defaults (`protected_hardlinks=1`, `protected_regular=1`) by `contrib/dev/test-crossuid.sh`.

## Spools in use

| Spool | Producer → consumer | Kind | Payload contract |
|---|---|---|---|
| `inventory` | inventory intake → core | `inventory.snapshot` | [inventory.schema.json](inventory.schema.json) |
| `intelligence` | parser → core | `advisory.revision` | [advisory.schema.json](advisory.schema.json) |
| `delivery` | core → notify | `delivery.request` (`message_id` = `attempt_id`) | [delivery.schema.json](delivery.schema.json) |
| `receipts` | notify → core | `delivery.receipt` (`message_id` = `<attempt_id>.<outcome>`) | [receipt.schema.json](receipt.schema.json) |

Every spool uses the same publication and consumption protocol below; the core is the producer of `delivery` and the consumer of the other three.

## Manifest envelope

One JSON object per file, named `<message_id>.json`, with the shape given in [manifest.schema.json](manifest.schema.json):

| Field | Meaning |
|---|---|
| `schema_version` | `1` |
| `message_id` | Stable producer-chosen ID, `[A-Za-z0-9][A-Za-z0-9._-]{0,127}`; a retry reuses it |
| `kind` | Dotted type, e.g. `inventory.snapshot`, `delivery.receipt`; consumers accept only configured kinds |
| `producer` | Declared producer; consumers check it against configuration. **Not authentication** |
| `created_at` | RFC 3339 timestamp with zone |
| `content_sha256` | SHA-256 of the canonical payload JSON (sorted keys, no whitespace, ASCII) |
| `payload` | Kind-specific object, validated by its own contract |

**Strict parsing.** All of the following are rejected as invalid messages. They are quarantined, never retried, and canonical hashes of valid input are unchanged.

- input that is not UTF-8, or that starts with a byte order mark;
- duplicate keys;
- `NaN` and `Infinity` literals;
- numbers that overflow to infinity (e.g. `1e999`);
- integer literals longer than 64 digits;
- nesting deeper than 32;
- oversize input.

**Message identity** is `(message_id, kind, producer, content_sha256)`. `created_at` and serialization are not part of identity, so a rebuilt retry is still identical.

## Publication (producer)

1. Create `tmp/.<id>.<pid>.<random>.tmp` with `O_CREAT|O_EXCL|O_NOFOLLOW` and an explicit mode.
2. Write the complete bytes, `fsync()` the file and close it.
3. `link()` it to `new/<id>.json`. `link()` never replaces an existing name, and the producer owns the file, so protected hard links allow it.
4. `fsync()` the `new/` directory.
5. Unlink the temporary file. Producers clean up stale temporaries later with `cleanup_tmp()`.

Publication counts as acknowledged only when step 4 has succeeded. Any error, including `ENOSPC` or a sync failure, is reported to the caller and never treated as success.

If `new/<id>.json` already exists:

- **Same identity:** the publish is an idempotent success. The directory is synced again, because an earlier attempt may have crashed before step 4.
- **Different identity, or unreadable:** `SpoolConflict`. The existing entry is never overwritten.

If the earlier message was already claimed, the name is free and a retry becomes a new pending entry. The consumer's ingestion record then turns it into a no-op (same content) or a quarantined conflict (different content).

**Quotas are advisory.** Before publishing, the producer checks the file count, byte total, free space and free inodes in `new/`. Capacity reserved for urgent work can be used only by a producer configured to treat the message as urgent. A priority label inside a manifest has no authority. Because the check is not atomic across concurrent producers, the real limit must come from filesystem quotas or separate mounts.

## Consumption (consumer)

1. **Scan** `new/` oldest first, without following symlinks. At most `max_examine` (10,000) entries are examined, and only the `limit` oldest are kept in memory. A truncated scan sets `last_scan_truncated` (a backlog alarm). Invalid names, symlinks and non-regular files are returned too, so they can be claimed and quarantined.
2. **Claim.** `rename()` the entry into `claim/<stem>.<ns>.<random>.claim`, then `fsync(claim/)` and `fsync(new/)`.
   - `<stem>` is the message ID, or `_invalid-<hash16>` for a bad name. A message ID cannot start with `_`, so the two never collide.
   - Every entry type is claimed.
   - From now on the name in `new/` is free. A replacement published under it is a separate pending entry and is never consumed by this claim.
   - The core keeps a bounded window of claims per spool (default 32) and refills it from `new/` only when it drops below half.
3. **Read** the claimed entry relative to the directory handle (`O_NOFOLLOW|O_NONBLOCK`) into a bounded in-memory copy. Reject it unless:
   - it is a regular file;
   - it has at most 2 hard links (the producer may not yet have removed its `tmp/` name);
   - its owner matches the expected UIDs, if configured;
   - it is within the size limit.

   An entry rejected here is quarantined as it is (there is no complete copy).
4. **Privatize** (v2.1), before any validation or commit:
   1. Write the bytes to `claim/.<base>.private.<random>.tmp` (mode `0640`), keep the publication mtime, `fsync` it.
   2. `link()` it to `claim/<base>.private` (no clobber; if a concurrent consumer won, its copy is used), remove the temporary name, `fsync(claim/)`.
   3. Unlink `claim/<base>.claim`, the producer's inode, and `fsync(claim/)`. A descriptor the producer still holds now points at an unlinked file.

   A `.private` file is read with stricter checks: owner = the consumer's effective UID. Then check the envelope, the content hash, that the claim stem equals `message_id`, and the allowed kinds and producers. **Every later step uses only the private file's bytes**, and their SHA-256 (`raw_sha256`) is committed with the ingestion receipt.
5. **Commit** the effects and an ingestion record keyed by message identity in the consumer's own durable state, in one transaction.
6. **Archive.**
   1. `link()` the private file to `done/<id>.<raw_sha256[:16]>.json` (both consumer-owned, same filesystem). If the name already exists, it counts only if its bytes hash to `raw_sha256`; otherwise `SpoolConflict`, and the claim stays.
   2. `fsync(done/)`, on every path, including when the name already existed.
   3. Unlink the private claim and `fsync(claim/)`.

   The archive holds exactly the accepted bytes, and the receipt's `message_id` and `raw_sha256` name it.
7. **Recovery.** Each run processes claims left in `claim/` oldest first, before or alongside new claims. If both `<base>.claim` and `<base>.private` exist, the private copy is the claim and the `.claim` is removed. Temporary files in `claim/` are ignored and removed by `maintain()`.

| Crash point | State | Recovery |
|---|---|---|
| Publication, before `link()` | Nothing published | The producer retries |
| Publication, after `link()`, before `fsync(new/)` | The entry may or may not survive | The producer retries idempotently |
| After claim | Producer's entry in `claim/`, nothing committed | Claims are re-read and privatized |
| Privatize: temporary written | `.claim` plus a temporary file | Re-privatized; `maintain()` removes the temporary |
| Privatize: linked, `.claim` not removed | `.claim` and `.private` | The `.private` is used; the `.claim` is removed |
| After commit | Receipt committed, private claim present | The receipt makes it a no-op; then archive from the private bytes |
| Archive linked, `done/` not synced or claim not removed | Archive and private claim | Archive verified by hash, `done/` synced, then the claim is removed |
| After the claim is removed | Done | — |
| Producer writes through a retained descriptor after privatization | The producer's inode is unlinked | No effect on the accepted bytes |

The crash rows are exercised with a real `SIGKILL` by `tests/test_crash.py` and as Python exceptions by `tests/test_spool.py`. The retained-descriptor row is tested in-process (`test_spool.py`) and across UIDs (`test_crossuid.py`). Disappearing from `new/` never means a message was handled. The consumer's committed state is the authority.

## Quarantine

A rejected claimed entry is handled in this order:
1. Rename it into `quarantine/<stem>.<ns>.<random>`.
2. Write `<that>.reason.json` (reason, claim name, and the SHA-256 of the private copy if one was read).
3. Sync both directories.

**Limits** are `max_quarantine_files` (default 1,000) and `max_quarantine_bytes` (default 256 MiB). Both count entries **and** reason records. When quarantine is full, `SpoolFull` is raised and the poison entry stays in `claim/`. The caller alerts and skips it for the run. It never loops, and it never uses urgent capacity in `new/`.

**Maintenance.** `maintain()` repairs interrupted operations: an entry without a reason record gets `{"reason": "interrupted quarantine"}`; reason records without an entry, and abandoned `done/` and `claim/` temporaries, are removed after a grace period of 1 h. The core runs it via `vulnmon-core maintain` (daily).

Since v2.1 a quarantined entry is the consumer's private copy, except entries rejected by the bounded read itself (wrong type, links, owner or size), which are moved as they are. Quarantine is forensic material, never authoritative.

## Health

`stats()` reports:
- the number and byte total of pending entries;
- the number of claimed entries;
- the age of the oldest pending or claimed entry (from its mtime);
- the number of quarantined entries and the quarantine byte total.

These are exported for the watchdog; the watchdog never reads the spool directly.

## Known limitations of v2.1

- A message's bytes are briefly in `claim/` twice while it is privatized; size spool storage accordingly (review R-16).
- Payloads are inline only. References to immutable blobs (raw evidence) are deferred until the evidence store exists.
- Quotas are advisory. Hard limits come from filesystem quotas or separate mounts at deployment.
- Ordering is by mtime, which is a best-effort publication time. Priority selection belongs to the core scheduler, not the spool. A truncated scan orders only the entries it examined.
- Process crashes are tested with `SIGKILL`. Power loss is not simulated: durability relies on the kernel and storage honouring `fsync()`, which must be validated on the target storage stack (architecture §15.1).
