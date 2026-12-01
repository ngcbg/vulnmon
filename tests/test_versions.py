"""Debian version semantics (step 6 §10, review R-14).

Differential: apt_pkg and the Python validator must agree with dpkg on a
corpus. Runs fully in the Ubuntu container and CI; on hosts without dpkg or
python3-apt the differential parts are skipped.
"""
import random
import shutil
import subprocess
import unittest

from vulnmon.correlatord.matchers import versions

DPKG = shutil.which("dpkg")

HAND = [
    "1.0", "1.0-1", "1:1.0-1ubuntu1", "1:1.0-1ubuntu2", "0:1.0", "1.0~rc1", "1.0~~", "1.0~",
    "1.0+dfsg-1", "1.0.1-1build1", "2:8.3.6-0ubuntu0.24.04.2", "8.3.6-0ubuntu0.24.04.10",
    "1.0-1+deb12u1", "1.0-1~bpo12+1", "7.4.33-1+ubuntu22.04.1+deb.sury.org+1", "1:2.3:4-1",
    "1.0-1-1", "10", "9", "1.0a", "1.0A", "1.0.a", "1.0-a", "1a-1", "0", "00", "1.00", "1.0-0",
    # invalid
    "", " ", "a1.0", "-1", "1.0-", ":1.0", "1:", "a:1.0", "-1:1.0", "1.0 1", "1.0_1", "1.0-1_1",
    "1.0-1:1", "99999999999:1.0", "1.0-1é", "1.0\t", " 1.0", "1.0 ", "+1:1.0", "1.0-~", "1.0-+",
]
ALPHABET = "0123456789.+~-:abz"


def corpus(n=300, seed=6):
    rng = random.Random(seed)
    items = list(HAND)
    while len(items) < n:
        epoch = rng.choice(["", "", "", "1:", "2:", "0:"])
        upstream = rng.choice("0123456789") + "".join(rng.choice(ALPHABET[:-4] + "ab")
                                                      for _ in range(rng.randint(0, 6)))
        revision = rng.choice(["", "-1", "-0ubuntu1", "-1ubuntu0.24.04.1", "-1~bpo1",
                               "-" + "".join(rng.choice("0123456789.+~ab")
                                             for _ in range(rng.randint(0, 4)))])
        if rng.random() < 0.1:   # sprinkle invalid characters
            upstream += rng.choice("_ !/")
        items.append(epoch + upstream + revision)
    return items


def dpkg_valid(version):
    return subprocess.run(["dpkg", "--validate-version", version], check=False,
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0


def dpkg_compare(left, right):
    for op, sign in (("lt", -1), ("eq", 0)):
        if subprocess.run(["dpkg", "--compare-versions", left, op, right], check=False,
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0:
            return sign
    return 1


def sign(value):
    return (value > 0) - (value < 0)


class ValidatorTests(unittest.TestCase):
    def test_known_cases(self):
        for good in ("1.0", "1:1.0-1ubuntu1", "1.0~rc1", "1:2.3:4-1", "1.0-1-1"):
            self.assertTrue(versions.valid(good), good)
        for bad in ("", "a1.0", "1.0-", ":1.0", "1:", "-1:1.0", "1.0 1", "1.0_1",
                    "99999999999:1.0", "1.0-1:1", "+1:1.0", None, 1):
            self.assertFalse(versions.valid(bad), repr(bad))

    @unittest.skipUnless(DPKG, "dpkg required for the differential test")
    def test_validator_matches_dpkg(self):
        mismatches = [v for v in corpus() + list(versions.STRICTER_THAN_DPKG)
                      if versions.valid(v) != dpkg_valid(v)]
        # The only allowed differences: versions dpkg accepts that we reject.
        self.assertEqual(sorted(set(mismatches)), sorted(versions.STRICTER_THAN_DPKG))
        self.assertTrue(all(dpkg_valid(v) for v in versions.STRICTER_THAN_DPKG))


class ComparatorTests(unittest.TestCase):
    @unittest.skipUnless(DPKG, "dpkg required for the differential test")
    def test_compare_matches_dpkg(self):
        valid = [v for v in corpus() if versions.valid(v)]
        rng = random.Random(14)
        pairs = [(rng.choice(valid), rng.choice(valid)) for _ in range(300)]
        pairs += [("1.0~rc1", "1.0"), ("1:1.0", "2.0"), ("1.0-1ubuntu1", "1.0-1ubuntu10"),
                  ("1.0", "1.0-0"), ("1.0a", "1.0+"), ("00", "0")]
        mismatches = [(a, b) for a, b in pairs
                      if sign(versions.compare(a, b)) != dpkg_compare(a, b)]
        self.assertEqual(mismatches, [])

    @unittest.skipUnless(DPKG, "dpkg required for the fallback")
    def test_dpkg_fallback_matches_dpkg(self):
        from unittest import mock
        valid = [v for v in corpus(120) if versions.valid(v)]
        rng = random.Random(15)
        pairs = [(rng.choice(valid), rng.choice(valid)) for _ in range(40)]
        with mock.patch.object(versions, "apt_pkg", None):
            self.assertEqual(versions.method(), "dpkg")
            self.assertEqual([sign(versions.compare(a, b)) for a, b in pairs],
                             [dpkg_compare(a, b) for a, b in pairs])

    @unittest.skipUnless(versions.apt_pkg is not None, "python3-apt required")
    def test_apt_pkg_is_preferred(self):
        self.assertEqual(versions.method(), "apt_pkg")

    def test_unavailable_comparator_is_explicit(self):
        from unittest import mock
        with mock.patch.object(versions, "apt_pkg", None), \
                mock.patch.object(versions, "_dpkg_available", return_value=False):
            self.assertIsNone(versions.method())
            with self.assertRaises(versions.ComparatorUnavailable):
                versions.compare("1", "2")
