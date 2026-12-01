"""Durable filesystem spool, protocol v2.1: one producer direction, one consumer.

Layout (all on one filesystem; ownership and modes in contracts/protocol.md)::

    <root>/tmp/          producer-private temporary files
    <root>/new/          published manifests awaiting a claim (sticky, consumer-owned)
    <root>/claim/        consumer-private, claimed and in flight
    <root>/done/         consumer-owned archive of the exact accepted bytes
    <root>/quarantine/   consumer-private rejected entries with reason records

The producer publishes by ``link()`` of its own file (no clobber). The consumer
claims by ``rename()`` into ``claim/`` (never a hard link of a producer file,
which ``fs.protected_hardlinks`` refuses across UIDs). On the first read it
writes a durable consumer-owned copy of the bytes (``.private``) and drops the
producer's inode, so accepted evidence never depends on a producer-owned file
(v2.1). It validates that copy, the caller commits, and the copy is archived
by hard link into ``done/``. Every operation works relative to directory file descriptors
opened without following symlinks. Consumers MUST deduplicate by
``(message_id, content_sha256)`` in their own committed state.
"""
from contextlib import ExitStack
from dataclasses import dataclass, field
from datetime import datetime, timezone
import errno
import hashlib
import heapq
import os
import re
import secrets
import stat
import time

from vulnmon.common.contracts import (
    ContractError, canonical, digest, fields, loads, string, timestamp,
)

SCHEMA_VERSION = 1            # manifest envelope version (unchanged by protocol v2)
PROTOCOL_VERSION = "2.1"
SUBDIRS = ("tmp", "new", "claim", "done", "quarantine")
CONSUMER_DIRS = frozenset({"claim", "done", "quarantine"})
PRODUCER_DIRS = frozenset({"tmp"})
DEV_MODES = {"tmp": 0o700, "new": 0o1770, "claim": 0o700, "done": 0o700, "quarantine": 0o700}
DEFAULT_MAX_MESSAGE_BYTES = 64 * 1024 * 1024
DEFAULT_MAX_EXAMINE = 10_000
DEFAULT_MAX_QUARANTINE_FILES = 1000
DEFAULT_MAX_QUARANTINE_BYTES = 256 * 1024 * 1024
DEFAULT_ORPHAN_GRACE_SECONDS = 3600
MESSAGE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
KIND = re.compile(r"[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)+")
SHA256 = re.compile(r"[0-9a-f]{64}")
SUFFIX = ".json"
CLAIM_SUFFIX = ".claim"
PRIVATE_SUFFIX = ".private"
REASON_SUFFIX = ".reason.json"
INVALID_PREFIX = "_invalid-"   # MESSAGE_ID cannot start with "_"

_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_READ_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
_CREATE_FLAGS = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC


class SpoolError(RuntimeError):
    """Operational failure; the operation was not acknowledged."""


class SpoolConflict(SpoolError):
    """A message ID is already bound to different content."""


class SpoolFull(SpoolError):
    """Quota, reserve, quarantine or free-space limit reached; retry later or escalate."""


class InvalidMessage(ContractError):
    """The entry must not be processed; the consumer should quarantine it."""


@dataclass(frozen=True)
class Quota:
    """Advisory limits checked before publication (not atomic across producers).

    ``reserved_*`` capacity is usable only by ``publish(..., urgent=True)``. Whether
    work is urgent is the producer's trusted configuration, never a manifest field.
    """
    max_files: int
    max_bytes: int
    reserved_files: int = 0
    reserved_bytes: int = 0
    min_free_bytes: int = 0
    min_free_inodes: int = 0


@dataclass(frozen=True)
class Published:
    name: str
    message_id: str
    content_sha256: str
    duplicate: bool


@dataclass(frozen=True)
class Entry:
    name: str
    size: int
    mtime_ns: int
    regular: bool
    valid_name: bool
    claimed: bool = False


@dataclass(frozen=True)
class Message:
    name: str                 # consumer-owned private claim name in claim/
    message_id: str
    kind: str
    producer: str
    created_at: str
    content_sha256: str
    payload: dict
    raw_sha256: str
    size: int
    published_ns: int
    raw: bytes = field(repr=False, default=b"")   # the private copy that was validated


@dataclass(frozen=True)
class Stats:
    files: int
    bytes: int
    oldest_age_seconds: float | None
    quarantined: int
    claimed: int = 0
    quarantine_bytes: int = 0


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def make_manifest(kind, producer, message_id, payload, created_at=None):
    manifest = {
        "schema_version": SCHEMA_VERSION,
        "message_id": message_id,
        "kind": kind,
        "producer": producer,
        "created_at": created_at or utc_now(),
        "content_sha256": digest(payload),
        "payload": payload,
    }
    validate_manifest(manifest)
    return manifest


def validate_manifest(manifest):
    fields(manifest, ("schema_version", "message_id", "kind", "producer",
                      "created_at", "content_sha256", "payload"))
    if type(manifest["schema_version"]) is not int or manifest["schema_version"] != SCHEMA_VERSION:
        raise ContractError("unsupported manifest schema version")
    for key, pattern in (("message_id", MESSAGE_ID), ("kind", KIND), ("content_sha256", SHA256)):
        if not isinstance(manifest[key], str) or not pattern.fullmatch(manifest[key]):
            raise ContractError(f"invalid {key}")
    if len(manifest["kind"]) > 64:
        raise ContractError("invalid kind")
    string(manifest["producer"], "producer")
    timestamp(manifest["created_at"])
    if not isinstance(manifest["payload"], dict):
        raise ContractError("payload must be an object")
    if digest(manifest["payload"]) != manifest["content_sha256"]:
        raise ContractError("content hash does not match payload")
    return manifest


def _same_message(left, right):
    keys = ("message_id", "kind", "producer", "content_sha256")
    return all(left[k] == right[k] for k in keys)


def _valid_name(name):
    return name.endswith(SUFFIX) and MESSAGE_ID.fullmatch(name[:-len(SUFFIX)]) is not None


def _name_hash(name):
    return hashlib.sha256(name.encode("utf-8", "surrogateescape")).hexdigest()[:16]


def claim_stem(name):
    """Message ID (or ``_invalid-<hash>``) encoded in a claim or private name, else None."""
    parts = name.rsplit(".", 3)
    if len(parts) != 4 or "." + parts[3] not in (CLAIM_SUFFIX, PRIVATE_SUFFIX):
        return None
    return parts[0]


def claim_base(name):
    """Stable key of one claim across privatization (``.claim`` -> ``.private``)."""
    for suffix in (CLAIM_SUFFIX, PRIVATE_SUFFIX):
        if claim_stem(name) is not None and name.endswith(suffix):
            return name[:-len(suffix)]
    return name


def _private_name(name):
    """``<base>.claim`` -> ``<base>.private``; None for any other name."""
    if claim_stem(name) is None or not name.endswith(CLAIM_SUFFIX):
        return None
    return name[:-len(CLAIM_SUFFIX)] + PRIVATE_SUFFIX


class Spool:
    def __init__(self, root, *, max_message_bytes=DEFAULT_MAX_MESSAGE_BYTES, quota=None,
                 file_mode=0o640, expected_uids=None,
                 max_quarantine_files=DEFAULT_MAX_QUARANTINE_FILES,
                 max_quarantine_bytes=DEFAULT_MAX_QUARANTINE_BYTES,
                 max_examine=DEFAULT_MAX_EXAMINE, fault=None):
        self.root = os.fspath(root)
        self.max_message_bytes = max_message_bytes
        self.quota = quota
        self.file_mode = file_mode
        self.expected_uids = None if expected_uids is None else frozenset(expected_uids)
        self.max_quarantine_files = max_quarantine_files
        self.max_quarantine_bytes = max_quarantine_bytes
        self.max_examine = max_examine
        self.last_scan_truncated = False
        # Test hook: called with a named protocol point; raising simulates a crash there.
        self._fault = fault or (lambda point: None)

    # -- directories -------------------------------------------------------

    def ensure(self):
        """Create the layout with protocol modes (development/tests, single UID).

        Deployment sets the real ownership of contracts/protocol.md §Layout.
        """
        os.makedirs(self.root, mode=0o755, exist_ok=True)
        with ExitStack() as stack:
            root = self._open_root(stack)
            for name in SUBDIRS:
                try:
                    os.mkdir(name, 0o700, dir_fd=root)
                except FileExistsError:
                    continue
                fd = os.open(name, _DIR_FLAGS, dir_fd=root)
                try:
                    os.fchmod(fd, DEV_MODES[name])
                finally:
                    os.close(fd)
            for name in SUBDIRS:
                self._open_dir(stack, root, name)
            os.fsync(root)

    def _open_root(self, stack):
        fd = os.open(self.root, _DIR_FLAGS)
        stack.callback(os.close, fd)
        self._check_dir(fd, self.root)
        return fd

    def _open_dir(self, stack, root, name):
        try:
            fd = os.open(name, _DIR_FLAGS, dir_fd=root)
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                raise SpoolError(f"spool {name}/ is not a real directory") from exc
            raise
        stack.callback(os.close, fd)
        self._check_dir(fd, name, private=name in CONSUMER_DIRS or name in PRODUCER_DIRS)
        return fd

    @staticmethod
    def _check_dir(fd, name, private=False):
        st = os.fstat(fd)
        if not stat.S_ISDIR(st.st_mode):
            raise SpoolError(f"spool {name} is not a directory")
        if st.st_mode & stat.S_IWOTH:
            raise SpoolError(f"spool {name} is world-writable")
        if private:
            # tmp/ belongs to the producer; claim/, done/, quarantine/ to the consumer.
            if st.st_uid != os.geteuid():
                raise SpoolError(f"spool {name}/ is not owned by this identity")
            if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
                raise SpoolError(f"spool {name}/ is writable by others")

    def _dirs(self, stack, *names):
        root = self._open_root(stack)
        return [self._open_dir(stack, root, name) for name in names]

    # -- reading -----------------------------------------------------------

    def _read_at(self, dirfd, name, *, own=False):
        """Read a bounded private copy of a regular file; returns (bytes, stat).

        ``own``: the file must be this identity's (private claims, archives)
        instead of a configured producer's.
        """
        try:
            fd = os.open(name, _READ_FLAGS, dir_fd=dirfd)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise InvalidMessage("entry is a symbolic link") from exc
            raise
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise InvalidMessage("entry is not a regular file")
            if st.st_nlink > 2:
                # 1 = normal; 2 = producer has not yet unlinked its tmp/ name.
                raise InvalidMessage("entry has unexpected hard links")
            if own:
                if st.st_uid != os.geteuid():
                    raise InvalidMessage(f"private file owned by unexpected uid {st.st_uid}")
            elif self.expected_uids is not None and st.st_uid not in self.expected_uids:
                raise InvalidMessage(f"entry owned by unexpected uid {st.st_uid}")
            if st.st_size > self.max_message_bytes:
                raise InvalidMessage("entry exceeds message size limit")
            chunks, remaining = [], self.max_message_bytes + 1
            while remaining > 0:
                chunk = os.read(fd, min(remaining, 1 << 20))
                if not chunk:
                    break
                chunks.append(chunk)
                remaining -= len(chunk)
            raw = b"".join(chunks)
            if len(raw) > self.max_message_bytes:
                raise InvalidMessage("entry exceeds message size limit")
            return raw, st
        finally:
            os.close(fd)

    def _parse(self, raw):
        try:
            return validate_manifest(loads(raw, self.max_message_bytes))
        except InvalidMessage:
            raise
        except ContractError as exc:
            raise InvalidMessage(str(exc)) from exc

    def _oldest(self, dirfd, limit, match=None):
        """Bounded selection of the ``limit`` oldest entries (memory O(limit))."""
        heap, examined, truncated = [], 0, False
        with os.scandir(dirfd) as it:
            for item in it:
                if match is not None and not match(item.name):
                    continue
                if examined >= self.max_examine:
                    truncated = True
                    break
                examined += 1
                try:
                    st = item.stat(follow_symlinks=False)
                except FileNotFoundError:
                    continue
                key = (-st.st_mtime_ns, _negate(item.name))
                record = (key, item.name, st)
                if len(heap) < limit:
                    heapq.heappush(heap, record)
                elif key > heap[0][0]:
                    heapq.heapreplace(heap, record)
        ordered = sorted(heap, key=lambda r: (r[2].st_mtime_ns, r[1]))
        return [(name, st) for _, name, st in ordered], truncated

    def scan(self, limit=100):
        """Oldest-first published entries in new/, including invalid ones.

        At most ``max_examine`` directory entries are examined; beyond that the
        result is the oldest among those examined and ``last_scan_truncated``
        is set (a backlog alarm, not an error).
        """
        if limit < 1:
            raise ValueError("limit must be positive")
        with ExitStack() as stack:
            (new,) = self._dirs(stack, "new")
            found, self.last_scan_truncated = self._oldest(new, limit)
        return [Entry(name, st.st_size, st.st_mtime_ns, stat.S_ISREG(st.st_mode), _valid_name(name))
                for name, st in found]

    def claims(self, limit=1000):
        """Oldest-first claimed entries in claim/ (in flight or left by a crash)."""
        with ExitStack() as stack:
            (claim,) = self._dirs(stack, "claim")
            found, _ = self._oldest(claim, limit, lambda n: not n.startswith("."))
        names = {name for name, _ in found}
        result = []
        for name, st in found:
            if _private_name(name) in names:
                continue   # interrupted privatization: the private copy is the claim
            stem = claim_stem(name)
            valid = stem is not None and not stem.startswith(INVALID_PREFIX) \
                and MESSAGE_ID.fullmatch(stem) is not None
            result.append(Entry(name, st.st_size, st.st_mtime_ns, stat.S_ISREG(st.st_mode),
                                valid, claimed=True))
        return result

    def claim(self, entry):
        """Move a published entry into claim/ under a unique name; None if gone.

        After the claim the name in new/ is free: a replacement published under
        it is a separate pending entry, never consumed by this claim.
        """
        name = entry.name if isinstance(entry, Entry) else entry
        if "/" in name or name in (".", ".."):
            raise ValueError("invalid entry name")
        stem = name[:-len(SUFFIX)] if _valid_name(name) else INVALID_PREFIX + _name_hash(name)
        target = f"{stem}.{time.time_ns()}.{secrets.token_hex(4)}{CLAIM_SUFFIX}"
        with ExitStack() as stack:
            new, claim = self._dirs(stack, "new", "claim")
            try:
                os.rename(name, target, src_dir_fd=new, dst_dir_fd=claim)
            except FileNotFoundError:
                return None
            self._fault("claim.renamed")
            os.fsync(claim)
            os.fsync(new)
            st = os.stat(target, dir_fd=claim, follow_symlinks=False)
        return Entry(target, st.st_size, st.st_mtime_ns, stat.S_ISREG(st.st_mode),
                     not stem.startswith(INVALID_PREFIX), claimed=True)

    def read(self, entry, *, kinds=None, producers=None):
        """Privatize and validate a CLAIMED entry (protocol v2.1).

        For a ``.claim`` entry (the producer's inode) the bounded read is first
        made durable as a consumer-owned ``.private`` file and the producer's
        inode is unlinked, BEFORE validation and before any commit. Returns a
        Message named after the private file, holding exactly its bytes. An
        entry failing the bounded read (type, links, owner, size) raises
        InvalidMessage and stays as it is; any later InvalidMessage leaves the
        private copy, which ``quarantine(entry)`` then moves.
        """
        name = entry.name if isinstance(entry, Entry) else entry
        stem = claim_stem(name)
        if stem is None or stem.startswith(INVALID_PREFIX) or not MESSAGE_ID.fullmatch(stem):
            raise InvalidMessage("invalid entry name")
        with ExitStack() as stack:
            (claim,) = self._dirs(stack, "claim")
            private = _private_name(name)
            if private is None:   # a private claim; drop any leftover producer inode
                raw, st = self._read_at(claim, name, own=True)
                private = name
                self._unlink_synced(claim, name[:-len(PRIVATE_SUFFIX)] + CLAIM_SUFFIX)
            else:
                try:
                    raw, st = self._read_at(claim, private, own=True)
                except FileNotFoundError:
                    raw, st = self._read_at(claim, name)
                    raw, st = self._privatize(claim, name, private, raw, st)
                else:   # interrupted privatization: drop the producer's inode now
                    self._unlink_synced(claim, name)
        name = private
        manifest = self._parse(raw)
        if stem != manifest["message_id"]:
            raise InvalidMessage("entry name does not match message_id")
        if kinds is not None and manifest["kind"] not in kinds:
            raise InvalidMessage(f"unexpected kind {manifest['kind']}")
        if producers is not None and manifest["producer"] not in producers:
            raise InvalidMessage(f"unexpected producer {manifest['producer']}")
        return Message(name, manifest["message_id"], manifest["kind"], manifest["producer"],
                       manifest["created_at"], manifest["content_sha256"], manifest["payload"],
                       hashlib.sha256(raw).hexdigest(), len(raw), st.st_mtime_ns, raw)

    def _privatize(self, claim, name, private, raw, st):
        """Durably publish ``raw`` as consumer-owned ``private``; drop the producer inode.

        No-clobber ``link()``: if a concurrent consumer privatized first, its
        copy wins and is returned. The private file keeps the publication mtime,
        so queue age and oldest-first order are unchanged.
        """
        tmpname = f".{private}.{secrets.token_hex(4)}.tmp"
        fd = os.open(tmpname, _CREATE_FLAGS, 0o640, dir_fd=claim)
        try:
            try:
                view = memoryview(raw)
                while view:
                    view = view[os.write(fd, view):]
                os.utime(fd, ns=(st.st_atime_ns, st.st_mtime_ns))
                os.fsync(fd)
            finally:
                os.close(fd)
            self._fault("privatize.written")
            try:
                os.link(tmpname, private, src_dir_fd=claim, dst_dir_fd=claim,
                        follow_symlinks=False)
                won = True
            except FileExistsError:
                won = False
        finally:
            try:
                os.unlink(tmpname, dir_fd=claim)
            except FileNotFoundError:
                pass
        os.fsync(claim)
        self._fault("privatize.linked")
        if not won:
            raw, st = self._read_at(claim, private, own=True)
        self._unlink_synced(claim, name, "privatize.claim_unlinked")
        return raw, os.stat(private, dir_fd=claim, follow_symlinks=False)

    def _unlink_synced(self, dirfd, name, point=None):
        try:
            os.unlink(name, dir_fd=dirfd)
        except FileNotFoundError:
            return False
        if point:
            self._fault(point)
        os.fsync(dirfd)
        return True

    # -- publication -------------------------------------------------------

    def publish(self, manifest, *, urgent=False):
        """Durably publish; returns only after file and directory entry are synced.

        Retrying an identical message (same ID, kind, producer and content hash)
        is idempotent even if ``created_at`` differs. A different message under an
        existing pending ID raises SpoolConflict and never overwrites.
        """
        validate_manifest(manifest)
        data = (canonical(manifest) + "\n").encode("ascii")
        if len(data) > self.max_message_bytes:
            raise SpoolFull("message exceeds size limit")
        name = manifest["message_id"] + SUFFIX
        with ExitStack() as stack:
            tmp, new = self._dirs(stack, "tmp", "new")
            existing = self._existing(new, name, manifest)
            if existing is not None:
                return existing
            self._check_quota(new, len(data), urgent)
            tmpname = f".{manifest['message_id']}.{os.getpid()}.{secrets.token_hex(8)}.tmp"
            try:
                fd = os.open(tmpname, _CREATE_FLAGS, self.file_mode, dir_fd=tmp)
                try:
                    os.fchmod(fd, self.file_mode)
                    self._fault("publish.tmp_created")
                    view = memoryview(data)
                    while view:
                        view = view[os.write(fd, view):]
                    self._fault("publish.tmp_written")
                    os.fsync(fd)
                    self._fault("publish.tmp_synced")
                finally:
                    os.close(fd)
                try:
                    os.link(tmpname, name, src_dir_fd=tmp, dst_dir_fd=new, follow_symlinks=False)
                except FileExistsError:
                    existing = self._existing(new, name, manifest)
                    if existing is None:
                        raise SpoolConflict(f"{name} appeared and vanished during publication")
                    return existing
                self._fault("publish.linked")
                os.fsync(new)
                self._fault("publish.dir_synced")
            finally:
                try:
                    os.unlink(tmpname, dir_fd=tmp)
                except FileNotFoundError:
                    pass
        return Published(name, manifest["message_id"], manifest["content_sha256"], False)

    def _existing(self, new, name, manifest):
        try:
            raw, _ = self._read_at(new, name)
        except FileNotFoundError:
            return None
        except InvalidMessage as exc:
            raise SpoolConflict(f"{name} exists and is unreadable: {exc}") from exc
        try:
            current = self._parse(raw)
        except InvalidMessage as exc:
            raise SpoolConflict(f"{name} exists with invalid content: {exc}") from exc
        if not _same_message(current, manifest):
            raise SpoolConflict(f"{name} already published with different content")
        # A previous attempt may have crashed before syncing the directory.
        os.fsync(new)
        return Published(name, manifest["message_id"], manifest["content_sha256"], True)

    def _check_quota(self, new, size, urgent):
        quota = self.quota
        if quota is None:
            return
        files, total = 0, 0
        with os.scandir(new) as it:
            for item in it:
                try:
                    total += item.stat(follow_symlinks=False).st_size
                    files += 1
                except FileNotFoundError:
                    pass
        max_files = quota.max_files - (0 if urgent else quota.reserved_files)
        max_bytes = quota.max_bytes - (0 if urgent else quota.reserved_bytes)
        if files + 1 > max_files or total + size > max_bytes:
            raise SpoolFull("spool quota reached" + ("" if urgent else " (urgent reserve held back)"))
        vfs = os.fstatvfs(new)
        if vfs.f_bavail * vfs.f_frsize < quota.min_free_bytes + 2 * size:
            raise SpoolFull("insufficient free disk space")
        if vfs.f_files and vfs.f_favail < quota.min_free_inodes + 2:
            raise SpoolFull("insufficient free inodes")

    # -- completion --------------------------------------------------------

    def archive(self, message):
        """Archive a consumed message AFTER the consumer committed its effects.

        Hard-links the consumer-owned private file to ``done/<id>.<raw16>.json``
        (named by the hash of the exact accepted bytes). An existing archive
        counts only if its bytes hash to ``message.raw_sha256``; otherwise
        SpoolConflict and the private claim stays. ``done/`` is synced on every
        path before the claim is removed. Returns False if the claim was already
        gone (completed by an earlier or concurrent attempt).
        """
        if not message.name.endswith(PRIVATE_SUFFIX):
            raise ValueError("archive() takes a Message returned by read()")
        archive = f"{message.message_id}.{message.raw_sha256[:16]}{SUFFIX}"
        with ExitStack() as stack:
            done, claim = self._dirs(stack, "done", "claim")
            try:
                os.link(message.name, archive, src_dir_fd=claim, dst_dir_fd=done,
                        follow_symlinks=False)
            except FileExistsError:
                try:
                    existing, _ = self._read_at(done, archive, own=True)
                except InvalidMessage as exc:
                    raise SpoolConflict(f"archive {archive} is not a valid archive: {exc}") from exc
                if hashlib.sha256(existing).hexdigest() != message.raw_sha256:
                    raise SpoolConflict(f"archive {archive} holds different bytes")
            except FileNotFoundError:
                pass   # private copy already archived and removed by an earlier attempt
            self._fault("archive.linked")
            os.fsync(done)
            self._fault("archive.dir_synced")
            return self._unlink_synced(claim, message.name, "archive.claim_unlinked")

    def quarantine(self, entry, reason, private_sha256=None):
        """Move a CLAIMED entry (any file type) into quarantine/ with a reason record.

        Given a ``.claim`` name whose private copy exists, the private copy is
        quarantined. Only entries that failed the bounded read are still the
        producer's inode. Limits count entries, reason records and bytes.
        """
        name = entry.name if isinstance(entry, (Entry, Message)) else entry
        if "/" in name or name in (".", ".."):
            raise ValueError("invalid entry name")
        stem = claim_stem(name) or INVALID_PREFIX + _name_hash(name)
        target = f"{stem}.{time.time_ns()}.{secrets.token_hex(4)}"
        record = canonical({"schema_version": SCHEMA_VERSION,
                            "claim_name": name if name.isprintable() else repr(name),
                            "reason": str(reason)[:1024], "private_sha256": private_sha256,
                            "quarantined_at": utc_now()}).encode("ascii") + b"\n"
        with ExitStack() as stack:
            claim, quarantine = self._dirs(stack, "claim", "quarantine")
            leftover = None
            private = _private_name(name)
            if private is not None:
                try:
                    os.stat(private, dir_fd=claim, follow_symlinks=False)
                    name, leftover = private, name   # quarantine the consumer-owned copy
                except FileNotFoundError:
                    pass
            try:
                size = os.stat(name, dir_fd=claim, follow_symlinks=False).st_size
            except FileNotFoundError:
                return None
            files, total = self._usage(quarantine)
            if files + 2 > self.max_quarantine_files or \
                    total + size + len(record) > self.max_quarantine_bytes:
                raise SpoolFull("quarantine full; poison entry left in claim/")
            os.rename(name, target, src_dir_fd=claim, dst_dir_fd=quarantine)
            self._fault("quarantine.moved")
            self._write_reason(quarantine, target, record)
            self._fault("quarantine.reason_written")
            os.fsync(quarantine)
            if leftover is not None:
                try:
                    os.unlink(leftover, dir_fd=claim)
                except FileNotFoundError:
                    pass
            os.fsync(claim)
        return target

    @staticmethod
    def _write_reason(dirfd, target, record):
        try:
            fd = os.open(target + REASON_SUFFIX, _CREATE_FLAGS, 0o640, dir_fd=dirfd)
        except FileExistsError:
            return
        try:
            os.write(fd, record)
            os.fsync(fd)
        finally:
            os.close(fd)

    # -- maintenance and health -------------------------------------------

    @staticmethod
    def _usage(dirfd, exclude_reasons=False, exclude_hidden=False):
        files = total = 0
        with os.scandir(dirfd) as it:
            for item in it:
                if exclude_reasons and item.name.endswith(REASON_SUFFIX):
                    continue
                if exclude_hidden and item.name.startswith("."):
                    continue   # interrupted privatization temp files (maintain() removes)
                try:
                    total += item.stat(follow_symlinks=False).st_size
                except FileNotFoundError:
                    continue
                files += 1
        return files, total

    def maintain(self, orphan_grace_seconds=DEFAULT_ORPHAN_GRACE_SECONDS):
        """Consumer-side recovery of interrupted quarantine, archive and privatize steps."""
        cutoff = time.time_ns() - int(orphan_grace_seconds * 1e9)
        result = {"reasons_added": 0, "orphan_reasons_removed": 0, "archive_tmp_removed": 0,
                  "claim_tmp_removed": 0}
        with ExitStack() as stack:
            done, quarantine, claim = self._dirs(stack, "done", "quarantine", "claim")
            with os.scandir(quarantine) as it:
                names = {item.name: item for item in it}
            for name, item in names.items():
                try:
                    st = item.stat(follow_symlinks=False)
                except FileNotFoundError:
                    continue
                if name.endswith(REASON_SUFFIX):
                    if name[:-len(REASON_SUFFIX)] not in names and st.st_mtime_ns < cutoff:
                        os.unlink(name, dir_fd=quarantine)
                        result["orphan_reasons_removed"] += 1
                elif name + REASON_SUFFIX not in names:
                    self._write_reason(quarantine, name, canonical({
                        "schema_version": SCHEMA_VERSION, "claim_name": None,
                        "reason": "interrupted quarantine", "private_sha256": None,
                        "quarantined_at": utc_now()}).encode("ascii") + b"\n")
                    result["reasons_added"] += 1
            if result["reasons_added"] or result["orphan_reasons_removed"]:
                os.fsync(quarantine)
            tmp = lambda n: n.startswith(".") and n.endswith(".tmp")   # noqa: E731
            result["archive_tmp_removed"] = self._prune_fd(done, cutoff, tmp)
            result["claim_tmp_removed"] = self._prune_fd(claim, cutoff, tmp)
        return result

    def stats(self):
        now = time.time_ns()
        files, total, oldest = 0, 0, None
        with ExitStack() as stack:
            new, claim, quarantine = self._dirs(stack, "new", "claim", "quarantine")
            for dirfd in (new, claim):
                with os.scandir(dirfd) as it:
                    for item in it:
                        try:
                            st = item.stat(follow_symlinks=False)
                        except FileNotFoundError:
                            continue
                        if dirfd == new:
                            files += 1
                            total += st.st_size
                        oldest = st.st_mtime_ns if oldest is None else min(oldest, st.st_mtime_ns)
            claimed, _ = self._usage(claim, exclude_hidden=True)
            quarantined, _ = self._usage(quarantine, exclude_reasons=True)
            _, quarantine_bytes = self._usage(quarantine)
        age = None if oldest is None else max(0.0, (now - oldest) / 1e9)
        return Stats(files, total, age, quarantined, claimed, quarantine_bytes)

    def cleanup_tmp(self, older_than_seconds):
        """Producer side: remove abandoned temporary files left by crashed publishes."""
        return self._prune("tmp", older_than_seconds,
                           lambda n: n.startswith(".") and n.endswith(".tmp"))

    def prune_done(self, older_than_seconds):
        """Retention for archived messages; callers apply the approved policy."""
        return self._prune("done", older_than_seconds, lambda n: n.endswith(SUFFIX))

    def _prune(self, subdir, older_than_seconds, match):
        cutoff = time.time_ns() - int(older_than_seconds * 1e9)
        with ExitStack() as stack:
            (dirfd,) = self._dirs(stack, subdir)
            return self._prune_fd(dirfd, cutoff, match)

    @staticmethod
    def _prune_fd(dirfd, cutoff, match):
        removed = 0
        with os.scandir(dirfd) as it:
            for item in it:
                try:
                    st = item.stat(follow_symlinks=False)
                except FileNotFoundError:
                    continue
                if match(item.name) and stat.S_ISREG(st.st_mode) and st.st_mtime_ns < cutoff:
                    os.unlink(item.name, dir_fd=dirfd)
                    removed += 1
        if removed:
            os.fsync(dirfd)
        return removed


class _negate:
    """Reverse string ordering inside the bounded max-heap."""
    __slots__ = ("value",)

    def __init__(self, value):
        self.value = value

    def __lt__(self, other):
        return self.value > other.value

    def __gt__(self, other):
        return self.value < other.value

    def __eq__(self, other):
        return self.value == other.value
