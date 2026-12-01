"""Producer and consumer under separate UIDs (reviews R-01, R-02, R-08, R-11, R-17).

Runs only with VULNMON_CROSSUID=1, as root inside the throwaway container of
contrib/dev/test-crossuid.sh (also a required CI job): it creates system users
and a layout following contracts/protocol.md, then drives each side as its own
process via runuser. With VULNMON_CROSSUID=1 a missing prerequisite FAILS the
suite instead of skipping it, so the CI gate cannot pass vacuously.
"""
import json
import os
from pathlib import Path
import pwd
import shutil
import subprocess
import tempfile
import unittest

SRC = Path(__file__).parents[1] / "src"
FIXTURES = Path(__file__).parent / "fixtures"
PRODUCER, CONSUMER, GROUP = "vmprod", "vmcons", "vmprodg"
REQUESTED = os.environ.get("VULNMON_CROSSUID") == "1"


def sh(*cmd, check=True):
    return subprocess.run(cmd, check=check, capture_output=True, text=True)


@unittest.skipUnless(REQUESTED, "set VULNMON_CROSSUID=1 (contrib/dev/test-crossuid.sh, CI)")
class CrossUidTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Requested explicitly: an unmet prerequisite is a failure, never a skip.
        if os.geteuid() != 0:
            raise AssertionError("VULNMON_CROSSUID=1 requires root (test setup only)")
        if shutil.which("runuser") is None:
            raise AssertionError("VULNMON_CROSSUID=1 requires runuser")
        if Path("/proc/sys/fs/protected_hardlinks").read_text().strip() != "1":
            raise AssertionError("fs.protected_hardlinks must be 1 for this test")
        if sh("getent", "group", GROUP, check=False).returncode != 0:
            sh("groupadd", GROUP)
        for user, opts in ((PRODUCER, ["-g", GROUP]), (CONSUMER, ["-G", GROUP])):
            if sh("id", user, check=False).returncode != 0:
                sh("useradd", "-M", "-s", "/usr/sbin/nologin", *opts, user)

    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="xuid-", dir="/tmp"))
        self.addCleanup(shutil.rmtree, self.root)
        os.chmod(self.root, 0o755)
        prod, cons = pwd.getpwnam(PRODUCER), pwd.getpwnam(CONSUMER)
        group = prod.pw_gid
        self.layout = {}
        for spool in ("intelligence", "inventory"):
            base = self.root / "spool" / spool
            base.mkdir(parents=True)
            os.chmod(base.parent, 0o755)
            os.chmod(base, 0o755)
            for sub, uid, gid, mode in (("tmp", prod.pw_uid, group, 0o700),
                                        ("new", cons.pw_uid, group, 0o1770),
                                        ("claim", cons.pw_uid, cons.pw_gid, 0o700),
                                        ("done", cons.pw_uid, cons.pw_gid, 0o700),
                                        ("quarantine", cons.pw_uid, cons.pw_gid, 0o700)):
                path = base / sub
                path.mkdir()
                os.chown(path, uid, gid)
                os.chmod(path, mode)
            self.layout[spool] = base
        core = self.root / "core"
        core.mkdir(mode=0o700)
        os.chown(core, cons.pw_uid, cons.pw_gid)
        self.db = core / "state.db"
        self.config = self.root / "core.toml"
        self.config.write_text("".join(
            f'[spools.{name}]\npath = "{path}"\nproducers = ["vulnctl-dev"]\n'
            f'owner_uids = [{prod.pw_uid}]\n' for name, path in self.layout.items())
            + '[urgency]\nurgent_sources = ["ubuntu-fixture"]\n'
            + '[sources.ubuntu-fixture]\ntrust = "fixture"\n'
            + 'authority = { vendor = "ubuntu", provenance = ["distro_archive"] }\n'
            + f'[reports]\npath = "{core / "reports"}"\n')
        os.chmod(self.config, 0o644)
        self.as_user(CONSUMER, "-m", "vulnmon.correlatord.cli", "--db", str(self.db),
                     "--config", str(self.config), "init")

    def as_user(self, user, *args, check=True):
        result = subprocess.run(
            ["runuser", "-u", user, "--", "env", f"PYTHONPATH={SRC}", "python3", *args],
            capture_output=True, text=True, cwd="/")
        if check and result.returncode != 0:
            self.fail(f"{user} {args} failed: {result.stderr[-2000:]}")
        return result

    def py(self, user, code, check=True):
        return self.as_user(user, "-c", code, check=check)

    def ingest(self, kind, fixture):
        out = self.as_user(PRODUCER, "-m", "vulnmon.cli", "--config", str(self.config),
                           f"ingest-{kind}", str(FIXTURES / fixture))
        return json.loads(out.stdout)

    def test_end_to_end_across_identities(self):
        self.ingest("inventory", "inventory.json")
        self.ingest("advisory", "advisory.json")
        out = self.as_user(CONSUMER, "-m", "vulnmon.correlatord.cli", "--db", str(self.db),
                           "--config", str(self.config), "run")
        summary = json.loads(out.stdout)
        self.assertEqual(summary["errors"], [])
        self.assertEqual(summary["intake"]["intelligence:accepted"], 1)
        self.assertEqual(summary["intake"]["inventory:accepted"], 1)
        self.as_user(CONSUMER, "-m", "vulnmon.correlatord.cli", "--db", str(self.db),
                     "--config", str(self.config), "report")
        findings = json.loads(self.as_user(CONSUMER, "-m", "vulnmon.cli", "--reports",
                                           str(self.root / "core" / "reports"),
                                           "findings").stdout)["findings"]
        self.assertEqual(len(findings), 1)
        cons = pwd.getpwnam(CONSUMER).pw_uid
        for base in self.layout.values():
            self.assertEqual((os.listdir(base / "new"), os.listdir(base / "claim")), ([], []))
            (archived,) = os.listdir(base / "done")
            st = (base / "done" / archived).stat()
            self.assertEqual((st.st_uid, st.st_nlink), (cons, 1))   # consumer-owned copy

    def test_producer_denied_private_state(self):
        self.ingest("advisory", "advisory.json")
        code = (
            "import os, sys\n"
            f"targets = {[str(self.layout['intelligence'] / d) for d in ('claim', 'done', 'quarantine')]}"
            f" + [{str(self.db)!r}]\n"
            "for path in targets:\n"
            "    try:\n"
            "        os.listdir(path) if not path.endswith('.db') else open(path, 'rb')\n"
            "        sys.exit('accessible: ' + path)\n"
            "    except PermissionError:\n"
            "        pass\n")
        self.py(PRODUCER, code)

    def test_consumer_cannot_hard_link_producer_file(self):
        """The premise of R-01: the v1 acknowledgement would fail here."""
        self.ingest("advisory", "advisory.json")
        new = self.layout["intelligence"] / "new"
        (name,) = os.listdir(new)
        result = self.py(CONSUMER, f"import os; os.link({str(new / name)!r}, "
                                   f"{str(self.layout['intelligence'] / 'done' / 'x')!r})",
                         check=False)
        self.assertIn("PermissionError", result.stderr)

    def test_replacement_after_claim_stays_pending(self):
        published = self.ingest("advisory", "advisory.json")
        base = str(self.layout["intelligence"])
        self.py(CONSUMER, f"from vulnmon.common.spool import Spool; s = Spool({base!r}); "
                          "[s.claim(e) for e in s.scan()]")
        # The producer deletes nothing it does not own, and may republish the name.
        replacement = json.loads((FIXTURES / "advisory.json").read_text())
        replacement["revision"] = 2
        self.py(PRODUCER, "from vulnmon.common.spool import Spool, make_manifest; "
                          f"Spool({base!r}).publish(make_manifest('advisory.revision', "
                          f"'vulnctl-dev', {published['message_id']!r}, {replacement!r}))")
        self.py(CONSUMER, "from vulnmon.common.spool import Spool; "
                          f"s = Spool({base!r}); (c,) = s.claims(); s.archive(s.read(c))")
        self.assertEqual(os.listdir(Path(base) / "new"), [published["message_id"] + ".json"])
        self.assertEqual(os.listdir(Path(base) / "claim"), [])
        self.assertEqual(len(os.listdir(Path(base) / "done")), 1)

    def test_quarantine_across_identities(self):
        new = self.layout["intelligence"] / "new"
        prod = pwd.getpwnam(PRODUCER)
        poison = new / "poison.json"
        poison.write_bytes(b'{"a":1e999}')
        os.chown(poison, prod.pw_uid, prod.pw_gid)
        os.chmod(poison, 0o640)
        out = self.as_user(CONSUMER, "-m", "vulnmon.correlatord.cli", "--db", str(self.db),
                           "--config", str(self.config), "run")
        self.assertEqual(json.loads(out.stdout)["intake"], {"intelligence:quarantined": 1})
        quarantine = self.layout["intelligence"] / "quarantine"
        self.assertEqual(len(os.listdir(quarantine)), 2)
        self.assertEqual(os.listdir(self.layout["intelligence"] / "claim"), [])
        # v2.1: the quarantined bytes are the consumer's private copy, not the producer inode.
        cons = pwd.getpwnam(CONSUMER).pw_uid
        self.assertTrue(all((quarantine / n).stat().st_uid == cons for n in os.listdir(quarantine)))

    def test_producer_descriptor_cannot_change_accepted_bytes(self):
        """Review R-11 across UIDs: mutation through a retained descriptor after the read."""
        published = self.ingest("advisory", "advisory.json")
        base = self.layout["intelligence"]
        path = base / "new" / (published["message_id"] + ".json")
        original = path.read_bytes()
        producer = subprocess.Popen(
            ["runuser", "-u", PRODUCER, "--", "python3", "-c",
             "import os, sys\n"
             f"f = open({str(path)!r}, 'r+b')\n"
             "print('ready', flush=True)\n"
             "sys.stdin.readline()\n"
             "f.seek(0); f.write(b'XXXX'); f.flush(); os.fsync(f.fileno())\n"
             "print(os.fstat(f.fileno()).st_nlink, flush=True)\n"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, cwd="/")
        self.addCleanup(producer.kill)
        self.assertEqual(producer.stdout.readline().strip(), "ready")
        # Consumer claims and reads (privatizes), then "crashes" before commit/archive.
        self.py(CONSUMER, "from vulnmon.common.spool import Spool; "
                          f"s = Spool({str(base)!r}); [s.read(s.claim(e)) for e in s.scan()]")
        producer.stdin.write("go\n")
        producer.stdin.flush()
        self.assertEqual(producer.stdout.readline().strip(), "0")   # unlinked everywhere
        producer.wait(timeout=10)
        out = self.as_user(CONSUMER, "-m", "vulnmon.correlatord.cli", "--db", str(self.db),
                           "--config", str(self.config), "run")
        self.assertEqual(json.loads(out.stdout)["intake"], {"intelligence:accepted": 1})
        (archived,) = os.listdir(base / "done")
        self.assertEqual((base / "done" / archived).read_bytes(), original)
        self.assertEqual(os.listdir(base / "claim"), [])


if __name__ == "__main__":
    unittest.main()
