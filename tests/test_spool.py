import errno
import os
from pathlib import Path
import stat
import tempfile
import time
import unittest

from vulnmon.common import receipts
from vulnmon.common.contracts import ContractError, canonical, digest, loads
from vulnmon.common.spool import (
    InvalidMessage, Quota, Spool, SpoolConflict, SpoolError, SpoolFull, claim_stem,
    make_manifest,
)

FIXTURES = Path(__file__).parent / "fixtures"


class Crash(Exception):
    pass


def crash_at(point, exc=None):
    def hook(name):
        if name == point:
            raise exc or Crash(point)
    return hook


def manifest(message_id="msg-1", payload=None, created_at="2026-11-26T08:00:00Z", **kw):
    return make_manifest(kw.get("kind", "inventory.snapshot"), kw.get("producer", "fixture"),
                         message_id, payload if payload is not None else {"value": 1}, created_at)


class SpoolTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / "spool"
        self.spool = Spool(self.root)
        self.spool.ensure()

    def ls(self, sub):
        return sorted(os.listdir(self.root / sub))

    def faulty(self, point, exc=None, **kw):
        return Spool(self.root, fault=crash_at(point, exc), **kw)

    def raw_entry(self, name, data):
        (self.root / "new" / name).write_bytes(data)

    def claim_one(self, spool=None):
        spool = spool or self.spool
        (entry,) = spool.scan()
        return spool.claim(entry)

    def test_layout_modes(self):
        modes = {d: stat.S_IMODE(os.stat(self.root / d).st_mode) for d in self.ls(".")}
        self.assertEqual(modes, {"tmp": 0o700, "new": 0o1770, "claim": 0o700,
                                 "done": 0o700, "quarantine": 0o700})

    def test_roundtrip_claim_and_archive(self):
        published = self.spool.publish(manifest())
        self.assertFalse(published.duplicate)
        self.assertEqual(self.ls("tmp"), [])
        claim = self.claim_one()
        self.assertEqual(self.ls("new"), [])
        self.assertEqual(claim_stem(claim.name), "msg-1")
        message = self.spool.read(claim, kinds={"inventory.snapshot"}, producers={"fixture"})
        self.assertEqual(message.payload, {"value": 1})
        # v2.1: the producer's inode is replaced by a consumer-owned private copy.
        self.assertEqual(self.ls("claim"), [message.name])
        self.assertTrue(message.name.endswith(".private"))
        self.assertEqual((self.root / "claim" / message.name).read_bytes(), message.raw)
        self.assertEqual(message.published_ns, claim.mtime_ns)   # queue age preserved
        self.assertTrue(self.spool.archive(message))
        self.assertEqual((self.ls("claim"), self.ls("done")),
                         ([], [f"msg-1.{message.raw_sha256[:16]}.json"]))
        self.assertFalse(self.spool.archive(message))   # idempotent

    def test_archive_holds_private_bytes_not_producer_inode(self):
        """Review R-11: a producer's retained descriptor cannot change accepted bytes."""
        self.spool.publish(manifest())
        with open(self.root / "new" / "msg-1.json", "r+b") as handle:   # retained by producer
            claim = self.claim_one()
            message = self.spool.read(claim)
            handle.seek(0)
            handle.write(b"XXXX")
            handle.flush()
            self.assertEqual(os.fstat(handle.fileno()).st_nlink, 0)   # no longer reachable
            producer_inode = os.fstat(handle.fileno()).st_ino
        # A consumer crash here (after commit, before archive) re-reads the private copy.
        again = self.spool.read(self.spool.claims()[0])
        self.assertEqual((again.raw, again.name), (message.raw, message.name))
        self.spool.archive(again)
        archived = self.root / "done" / self.ls("done")[0]
        self.assertEqual(archived.read_bytes(), message.raw)
        self.assertNotEqual(archived.stat().st_ino, producer_inode)
        self.assertEqual(archived.stat().st_nlink, 1)

    def test_interrupted_privatization_recovers_one_claim(self):
        for i, point in enumerate(("privatize.written", "privatize.linked",
                                   "privatize.claim_unlinked")):
            with self.subTest(point=point):
                self.spool.publish(manifest(f"priv-{i}"))
                with self.assertRaises(Crash):
                    self.faulty(point).read(self.claim_one())
                (entry,) = self.spool.claims()           # never two claims for one message
                message = self.spool.read(entry)
                self.assertEqual(message.message_id, f"priv-{i}")
                self.assertEqual([n for n in self.ls("claim") if not n.startswith(".")],
                                 [message.name])
                self.assertTrue(self.spool.archive(message))
        self.assertEqual(len(self.ls("done")), 3)
        # Only the crash before the link can leave a temporary file; maintenance removes it.
        for name in self.ls("claim"):
            os.utime(self.root / "claim" / name, (1, 1))
        self.assertLessEqual(self.spool.maintain()["claim_tmp_removed"], 1)
        self.assertEqual(self.ls("claim"), [])

    def test_disk_full_while_privatizing_accepts_nothing(self):
        self.spool.publish(manifest())
        claim = self.claim_one()
        with self.assertRaises(OSError) as ctx:
            self.faulty("privatize.written", OSError(errno.ENOSPC, "No space")).read(claim)
        self.assertEqual(ctx.exception.errno, errno.ENOSPC)
        self.assertEqual(self.ls("claim"), [claim.name])   # producer claim kept, no temp left
        self.assertEqual(self.spool.read(claim).payload, {"value": 1})

    def test_existing_archive_must_hold_the_same_bytes(self):
        """Review R-10: an existing archive name is not proof of completion."""
        self.spool.publish(manifest())
        message = self.spool.read(self.claim_one())
        bogus = self.root / "done" / f"msg-1.{message.raw_sha256[:16]}.json"
        bogus.write_bytes(b"other bytes")
        with self.assertRaises(SpoolConflict):
            self.spool.archive(message)
        self.assertEqual(self.ls("claim"), [message.name])
        bogus.unlink()
        os.link(self.root / "claim" / message.name, bogus)    # a genuine earlier link
        self.assertTrue(self.spool.archive(message))
        self.assertEqual(self.ls("claim"), [])

    def test_archive_syncs_done_before_removing_claim(self):
        self.spool.publish(manifest())
        message = self.spool.read(self.claim_one())
        done_fd = []
        real_fsync = os.fsync

        def tracking(fd):
            done_fd.append(os.readlink(f"/proc/self/fd/{fd}"))
            return real_fsync(fd)
        os.link(self.root / "claim" / message.name,
                self.root / "done" / f"msg-1.{message.raw_sha256[:16]}.json")   # crash after link
        os.fsync = tracking
        try:
            self.spool.archive(message)
        finally:
            os.fsync = real_fsync
        synced = [Path(p).name for p in done_fd]
        self.assertIn("done", synced)
        self.assertLess(synced.index("done"), synced.index("claim"))

    def test_message_id_with_invalid_prefix_is_valid(self):
        self.spool.publish(manifest("invalid-x"))
        message = self.spool.read(self.claim_one())
        self.assertEqual(message.message_id, "invalid-x")

    def test_replacement_after_claim_stays_pending(self):
        """Review R-02: acknowledgement must never consume an unprocessed replacement."""
        self.spool.publish(manifest())
        claim = self.claim_one()
        message = self.spool.read(claim)
        replacement = manifest(payload={"value": 2})
        self.assertFalse(self.spool.publish(replacement).duplicate)
        self.spool.archive(message)
        self.assertEqual(self.ls("new"), ["msg-1.json"])
        again = self.spool.read(self.claim_one())
        self.assertEqual(again.payload, {"value": 2})

    def test_claim_of_vanished_entry_returns_none(self):
        self.spool.publish(manifest())
        (entry,) = self.spool.scan()
        self.assertIsNotNone(self.spool.claim(entry))
        self.assertIsNone(self.spool.claim(entry))

    def test_identical_retry_is_idempotent_conflict_never_overwrites(self):
        self.spool.publish(manifest())
        retry = self.spool.publish(manifest(created_at="2026-11-26T09:00:00Z"))
        self.assertTrue(retry.duplicate)
        with self.assertRaises(SpoolConflict):
            self.spool.publish(manifest(payload={"value": 2}))
        with self.assertRaises(SpoolConflict):
            self.spool.publish(manifest(kind="advisory.normalized"))
        self.assertEqual(self.spool.read(self.claim_one()).payload, {"value": 1})

    def test_crash_before_link_publishes_nothing(self):
        for point in ("publish.tmp_created", "publish.tmp_written", "publish.tmp_synced"):
            with self.subTest(point=point), self.assertRaises(Crash):
                self.faulty(point).publish(manifest())
            self.assertEqual(self.ls("new"), [])
            self.assertEqual(self.ls("tmp"), [])
        self.assertFalse(self.spool.publish(manifest()).duplicate)

    def test_disk_full_is_explicit_failure(self):
        with self.assertRaises(OSError) as ctx:
            self.faulty("publish.tmp_written", OSError(errno.ENOSPC, "No space")).publish(manifest())
        self.assertEqual(ctx.exception.errno, errno.ENOSPC)
        self.assertEqual((self.ls("new"), self.ls("tmp")), ([], []))
        self.spool.publish(manifest())
        message = self.spool.read(self.claim_one())
        with self.assertRaises(OSError):
            self.faulty("archive.linked", OSError(errno.ENOSPC, "No space")).archive(message)
        self.assertEqual(self.ls("claim"), [message.name])    # claim kept until done/ is synced
        self.assertTrue(self.spool.archive(message))

    def test_crash_after_link_retry_completes(self):
        for i, point in enumerate(("publish.linked", "publish.dir_synced")):
            m = manifest(f"msg-{i}")
            with self.subTest(point=point):
                with self.assertRaises(Crash):
                    self.faulty(point).publish(m)
                self.assertEqual(self.ls("tmp"), [])
                self.assertTrue(self.spool.publish(m).duplicate)
        for claim in [self.spool.claim(e) for e in self.spool.scan()]:
            self.assertEqual(self.spool.read(claim).content_sha256,
                             digest({"value": 1}))

    def test_crash_after_claim_is_recovered_from_claims(self):
        self.spool.publish(manifest())
        (entry,) = self.spool.scan()
        with self.assertRaises(Crash):
            self.faulty("claim.renamed").claim(entry)
        self.assertEqual(self.ls("new"), [])
        (claim,) = self.spool.claims()
        self.assertTrue(claim.valid_name)
        self.assertEqual(self.spool.read(claim).message_id, "msg-1")

    def test_interrupted_archive_is_replayable(self):
        for i, point in enumerate(("archive.linked", "archive.dir_synced",
                                   "archive.claim_unlinked")):
            with self.subTest(point=point):
                self.spool.publish(manifest(f"ack-{i}"))
                message = self.spool.read(self.claim_one())
                with self.assertRaises(Crash):
                    self.faulty(point).archive(message)
                again = [c for c in self.spool.claims() if claim_stem(c.name) == f"ack-{i}"]
                if point == "archive.claim_unlinked":
                    self.assertEqual(again, [])
                else:
                    self.assertTrue(self.spool.archive(self.spool.read(again[0])))
                self.assertEqual(self.ls("claim"), [])
        self.assertEqual(len([n for n in self.ls("done") if not n.startswith(".")]), 3)
        self.assertEqual([n for n in self.ls("done") if n.startswith(".")], [])

    def test_hostile_entries_rejected_and_quarantined(self):
        good = manifest("good")
        bad_hash = dict(good, message_id="bad-hash", content_sha256="0" * 64)
        cases = {
            "not-json.json": b"{",
            "dupkey.json": b'{"a":1,"a":2}',
            "nan.json": b'{"a":NaN}',
            "overflow.json": canonical(good).replace('"value":1', '"value":1e999').encode(),
            "utf16.json": canonical(good).encode("utf-16"),
            "bigint.json": canonical(good).replace('"value":1', '"value":' + "9" * 5000).encode(),
            "deep.json": b"[" * 100000 + b"]" * 100000,
            "bad-hash.json": canonical(bad_hash).encode(),
            "renamed.json": canonical(good).encode(),
            "oversize.json": b" " * 200000,
            "bad name.json": canonical(good).encode(),
            "no-suffix": canonical(good).encode(),
        }
        for name, data in cases.items():
            self.raw_entry(name, data)
        os.symlink("/etc/passwd", self.root / "new" / "link.json")
        os.mkdir(self.root / "new" / "dir.json")
        hardlinked = self.root / "elsewhere"
        hardlinked.write_bytes(canonical(manifest("hard")).encode())
        os.link(hardlinked, self.root / "new" / "hard.json")
        os.link(hardlinked, self.root / "hardcopy")
        spool = Spool(self.root, max_message_bytes=100000, max_quarantine_files=100)
        entries = spool.scan(limit=100)
        self.assertEqual(len(entries), len(cases) + 3)
        for entry in entries:
            with self.subTest(entry=entry.name):
                claim = spool.claim(entry)
                with self.assertRaises(InvalidMessage):   # never a bare ValueError
                    spool.read(claim)
                self.assertIsNotNone(spool.quarantine(claim, "test rejection"))
        self.assertEqual((self.ls("new"), self.ls("claim")), ([], []))
        self.assertEqual(spool.stats().quarantined, len(entries))
        self.assertTrue(os.path.exists("/etc/passwd"))

    def test_kind_producer_and_owner_checks(self):
        self.spool.publish(manifest())
        claim = self.claim_one()
        for kw in ({"kinds": {"advisory.normalized"}}, {"producers": {"other"}}):
            with self.subTest(**{k: sorted(v) for k, v in kw.items()}), \
                    self.assertRaises(InvalidMessage):
                self.spool.read(claim, **kw)
        self.spool.publish(manifest("msg-2"))
        fresh = self.claim_one()   # the owner check applies to the producer's file
        with self.assertRaises(InvalidMessage):
            Spool(self.root, expected_uids={os.getuid() + 1}).read(fresh)
        Spool(self.root, expected_uids={os.getuid()}).read(fresh)

    def test_quarantine_limits_count_reasons_and_bytes(self):
        for i in range(3):
            self.raw_entry(f"p{i}.json", b"{")
        spool = Spool(self.root, max_quarantine_files=4)   # 2 entries + 2 reason records
        claims = [spool.claim(e) for e in spool.scan()]
        spool.quarantine(claims[0], "x")
        spool.quarantine(claims[1], "x")
        with self.assertRaises(SpoolFull):
            spool.quarantine(claims[2], "x")
        self.assertEqual(len(self.ls("claim")), 1)    # poison stays claimed, not in new/
        self.assertEqual(len(self.ls("quarantine")), 4)
        self.raw_entry("big.json", b"x" * 5000)
        spool = Spool(self.root, max_quarantine_bytes=4000)
        big = spool.claim("big.json")
        with self.assertRaises(SpoolFull):
            spool.quarantine(big, "x")

    def test_interrupted_quarantine_repaired_by_maintenance(self):
        self.raw_entry("p.json", b"{")
        claim = self.spool.claim("p.json")
        with self.assertRaises(Crash):
            self.faulty("quarantine.moved").quarantine(claim, "x")
        (entry,) = self.ls("quarantine")
        orphan = self.root / "quarantine" / "gone.1.2.reason.json"
        orphan.write_bytes(b"{}")
        os.utime(orphan, (1, 1))
        for sub in ("done", "claim"):
            abandoned = self.root / sub / ".m.1.ab.tmp"
            abandoned.write_bytes(b"partial")
            os.utime(abandoned, (1, 1))
        result = self.spool.maintain()
        self.assertEqual(result, {"reasons_added": 1, "orphan_reasons_removed": 1,
                                  "archive_tmp_removed": 1, "claim_tmp_removed": 1})
        self.assertEqual(self.ls("quarantine"), [entry, entry + ".reason.json"])
        reason = loads((self.root / "quarantine" / (entry + ".reason.json")).read_bytes())
        self.assertEqual(reason["reason"], "interrupted quarantine")
        self.assertEqual(self.spool.maintain()["reasons_added"], 0)

    def test_bounded_scan_keeps_oldest(self):
        for i in range(30):
            self.raw_entry(f"m{i:02d}.json", b"{}")
            os.utime(self.root / "new" / f"m{i:02d}.json", ns=(i * 10**9, (100 - i) * 10**9))
        spool = Spool(self.root)
        self.assertEqual([e.name for e in spool.scan(limit=3)],
                         ["m29.json", "m28.json", "m27.json"])
        self.assertFalse(spool.last_scan_truncated)
        limited = Spool(self.root, max_examine=10)
        self.assertEqual(len(limited.scan(limit=5)), 5)
        self.assertTrue(limited.last_scan_truncated)

    def test_unsafe_directories_rejected(self):
        new = self.root / "new"
        os.rename(new, self.root / "real-new")
        os.symlink(self.root / "real-new", new)
        with self.assertRaises(SpoolError):
            self.spool.publish(manifest())
        os.unlink(new)
        os.rename(self.root / "real-new", new)
        os.chmod(new, 0o777)
        try:
            with self.assertRaises(SpoolError):
                self.spool.scan()
        finally:
            os.chmod(new, 0o1770)
        for private in ("claim", "done", "quarantine", "tmp"):
            os.chmod(self.root / private, 0o770)
            try:
                with self.subTest(private=private), self.assertRaises(SpoolError):
                    if private == "tmp":
                        self.spool.publish(manifest("x"))
                    else:
                        self.spool.stats() if private != "done" else self.spool.maintain()
            finally:
                os.chmod(self.root / private, 0o700)

    def test_quota_reserves_urgent_capacity(self):
        size = len(canonical(manifest("q-0")).encode()) + 1
        spool = Spool(self.root, quota=Quota(max_files=3, max_bytes=100 * size, reserved_files=1))
        spool.publish(manifest("q-0"))
        spool.publish(manifest("q-1"))
        with self.assertRaises(SpoolFull):
            spool.publish(manifest("q-2"))
        spool.publish(manifest("q-2"), urgent=True)
        with self.assertRaises(SpoolFull):
            spool.publish(manifest("q-3"), urgent=True)
        self.assertTrue(spool.publish(manifest("q-0")).duplicate)
        with self.assertRaises(SpoolFull):
            Spool(self.root, quota=Quota(10, 10 ** 12, min_free_bytes=2 ** 62)).publish(
                manifest("q-4"), urgent=True)

    def test_cleanup_and_stats(self):
        with self.assertRaises(Crash):
            Spool(self.root, fault=crash_at("publish.tmp_synced")).publish(manifest())
        stale = self.root / "tmp" / ".abandoned.1.ab.tmp"
        stale.write_bytes(b"partial")
        os.utime(stale, (1, 1))
        (self.root / "tmp" / "keep").write_bytes(b"")
        self.assertEqual(self.spool.cleanup_tmp(60), 1)
        self.assertEqual(self.ls("tmp"), ["keep"])
        self.assertIsNone(self.spool.stats().oldest_age_seconds)
        self.spool.publish(manifest())
        self.spool.publish(manifest("msg-2"))
        claim = self.spool.claim("msg-1.json")
        stats = self.spool.stats()
        self.assertEqual((stats.files, stats.claimed, stats.quarantined), (1, 1, 0))
        self.assertGreaterEqual(stats.oldest_age_seconds, 0)
        self.spool.archive(self.spool.read(claim))
        os.utime(self.root / "done" / self.ls("done")[0], (1, 1))
        self.assertEqual(self.spool.prune_done(60), 1)

    def test_published_file_mode_and_bytes(self):
        Spool(self.root, file_mode=0o600).publish(manifest())
        path = self.root / "new" / "msg-1.json"
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(loads(path.read_bytes()), manifest())


class ManifestAndReceiptTests(unittest.TestCase):
    def test_manifest_validation(self):
        for kw in ({"message_id": "../etc"}, {"message_id": ".hidden"},
                   {"kind": "Inventory"}, {"producer": ""}, {"created_at": "2026-11-26T08:00:00"}):
            with self.subTest(**kw), self.assertRaises(ContractError):
                make_manifest(kw.get("kind", "a.b"), kw.get("producer", "p"),
                              kw.get("message_id", "m"), {}, kw.get("created_at"))
        with self.assertRaises(ContractError):
            make_manifest("a.b", "p", "m", [])
        with self.assertRaises(ContractError):        # canonical serialization errors
            make_manifest("a.b", "p", "m", {"x": float("inf")})

    def test_strict_loader(self):
        """Review R-03: every malformed input is a ContractError."""
        cases = [b"[" * 200000 + b"]" * 200000, b'{"a":1,"a":2}', b"\xff", b"1e999x",
                 b'{"a":1e999}', b'{"a":-1e999}', '{"a":1}'.encode("utf-16"),
                 '{"a":1}'.encode("utf-32"), b"\xef\xbb\xbf{}", b'{"a":' + b"9" * 5000 + b"}",
                 b'{"a":' + b"1" * 65 + b"}", b"[" * 33 + b"]" * 33, b'"\xed\xa0\x80"']
        for raw in cases:
            with self.subTest(raw=raw[:12]), self.assertRaises(ContractError):
                loads(raw)
        with self.assertRaises(ContractError):
            loads(b"[1]", limit=2)
        self.assertEqual(loads(b"[" * 32 + b"]" * 32), loads(b"[" * 32 + b"]" * 32))
        self.assertEqual(loads(b'{"a":-12,"b":1.5,"c":"\\u00e9"}'), {"a": -12, "b": 1.5, "c": "é"})
        self.assertEqual(loads(b'{"a":' + b"9" * 64 + b"}"), {"a": int("9" * 64)})

    def test_fixture_hashes_unchanged(self):
        """Strict parsing must not change canonical hashes of valid input."""
        for name, expected in (("inventory.json", "e1eb0d37c006eb79"),
                               ("advisory.json", "4131d41f525326cb")):
            payload = loads((FIXTURES / name).read_bytes())
            self.assertEqual(digest(payload)[:16], expected)

    def test_receipt_validation(self):
        good = {"event_id": "e1", "attempt_id": "a1", "channel": "pager", "outcome": "delivered",
                "occurred_at": "2026-11-26T08:00:00Z", "provider_reference": None, "detail": None}
        self.assertIs(receipts.validate(good), good)
        for change in ({"outcome": "read"}, {"detail": "x" * 2000}, {"event_id": ""},
                       {"extra": 1}, {"occurred_at": "yesterday"}):
            with self.subTest(change=change), self.assertRaises(ContractError):
                receipts.validate(dict(good, **change))


if __name__ == "__main__":
    unittest.main()
