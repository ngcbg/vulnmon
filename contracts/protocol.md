# Filesystem spool protocol v2

Implements architecture v0.3 §9.3–9.4. Reference implementation: `vulnmon.common.spool`. Design and rationale: [docs/design/step4-spool-hardening.md](../docs/design/step4-spool-hardening.md). This document describes the hand-off mechanism; it does not by itself make any producer's data trustworthy.

**v2 vs v1.** The manifest envelope (`schema_version: 1`) and publication are unchanged. Consumption changed. v1 acknowledged by hard-linking the producer's file into `done/`. Under `fs.protected_hardlinks=1` that fails across UIDs, and it left a check-then-act window. v2 claims by `rename()` and archives a consumer-owned copy of the accepted bytes.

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
   - `<stem>` is the message ID, or `invalid-<hash16>` for a bad name.
   - Every entry type is claimed.
   - From now on the name in `new/` is free. A replacement published under it is a separate pending entry and is never consumed by this claim.
   - The core keeps a bounded window of claims per spool (default 32) and refills it from `new/` only when it drops below half.
3. **Read** the claimed entry relative to the directory handle (`O_NOFOLLOW|O_NONBLOCK`) into a bounded private in-memory copy. Reject it unless:
   - it is a regular file;
   - it has at most 2 hard links (the producer may not yet have removed its `tmp/` name);
   - its owner matches the expected UIDs, if configured;
   - it is within the size limit.

   Then check the envelope, the content hash, that the claim stem equals `message_id`, and the allowed kinds and producers. **Every later decision uses only the private copy.**
4. **Commit** the effects and an ingestion record keyed by message identity in the consumer's own durable state, in one transaction.
5. **Archive.**
   1. Write the private bytes to `done/.<id>.<pid>.<random>.tmp` and `fsync` it.
   2. `link()` it to `done/<id>.<sha16>.json`. This is the consumer's own file. If the name already exists, an earlier attempt completed this step.
   3. `fsync(done/)`.
   4. Unlink the claim and `fsync(claim/)`.

   The archive holds exactly the accepted bytes. It does not depend on the producer's inode.
6. **Recovery.** Each run processes claims left in `claim/` oldest first, before or alongside new claims.

| Crash point | State | Recovery |
|---|---|---|
| Publication, before `link()` | Nothing published | The producer retries |
| Publication, after `link()`, before `fsync(new/)` | The entry may or may not survive | The producer retries idempotently |
| After claim | Entry in `claim/`, nothing committed | Claims are re-read |
| After commit | Receipt committed, claim present | The receipt makes it a no-op; then archive |
| Archive written or linked, claim not removed | Both present | Archive name exists; only the claim is removed |
| After the claim is removed | Done | — |
| Claimed bytes changed after commit | Receipt hash ≠ current bytes | Quarantined with an alert, never accepted |

Each row is exercised with a real `SIGKILL` by `tests/test_crash.py`, and as a Python exception by `tests/test_spool.py`. Disappearing from `new/` never means a message was handled. The consumer's committed state is the authority.

## Quarantine

A rejected claimed entry is handled in this order:
1. Rename it into `quarantine/<stem>.<ns>.<random>`.
2. Write `<that>.reason.json` (reason, claim name, and the SHA-256 of the private copy if one was read).
3. Sync both directories.

**Limits** are `max_quarantine_files` (default 1,000) and `max_quarantine_bytes` (default 256 MiB). Both count entries **and** reason records. When quarantine is full, `SpoolFull` is raised and the poison entry stays in `claim/`. The caller alerts and skips it for the run. It never loops, and it never uses urgent capacity in `new/`.

**Maintenance.** `maintain()` repairs interrupted operations: an entry without a reason record gets `{"reason": "interrupted quarantine"}`; reason records without an entry, and abandoned `done/` temporaries, are removed after a grace period of 1 h. The core runs it via `vulnmon-core maintain` (daily).

A quarantined entry can still be the producer's inode. It is forensic material, never authoritative.

## Health

`stats()` reports:
- the number and byte total of pending entries;
- the number of claimed entries;
- the age of the oldest pending or claimed entry (from its mtime);
- the number of quarantined entries and the quarantine byte total.

These are exported for the watchdog; the watchdog never reads the spool directly.

## Known limitations of v2

- Payloads are inline only. References to immutable blobs (raw evidence) are deferred until the evidence store exists.
- Quotas are advisory. Hard limits come from filesystem quotas or separate mounts at deployment.
- Ordering is by mtime, which is a best-effort publication time. Priority selection belongs to the core scheduler, not the spool. A truncated scan orders only the entries it examined.
- Process crashes are tested with `SIGKILL`. Power loss is not simulated: durability relies on the kernel and storage honouring `fsync()`, which must be validated on the target storage stack (architecture §15.1).
