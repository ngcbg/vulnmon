"""Debian version comparison and validation (step 6 design note §10, review R-14).

Comparison uses ``apt_pkg.version_compare`` from the distribution's python3-apt
(in-process). Without it, ``dpkg --compare-versions`` is the fallback; with
neither, comparison is unavailable and callers return ``unknown``. Validation
is a Python port of dpkg's ``parseversion`` rules, so it needs no subprocess;
tests/test_versions.py checks it and apt_pkg against dpkg on a corpus.
"""
import re
import subprocess

try:   # python3-apt is a distribution package tied to the system Python
    import apt_pkg
    apt_pkg.init_system()
except Exception:   # ImportError, or an apt configuration error
    apt_pkg = None

INT_MAX = 2**31 - 1
_UPSTREAM_OK = re.compile(r"[A-Za-z0-9.+~:-]*")
_REVISION_OK = re.compile(r"[A-Za-z0-9.+~]*")
_EPOCH = re.compile(r"[0-9]+")
# Deliberately stricter than dpkg: dpkg's strtol() also accepts a sign or leading
# blanks in the epoch ("+1:1.0"), and apt_pkg then orders such versions
# differently from dpkg (found by tests/test_versions.py). They are never
# legitimate, so they are invalid here and the result is "unknown".
STRICTER_THAN_DPKG = ("+1:1.0", "+0:1.0")


class ComparatorUnavailable(RuntimeError):
    pass


def method():
    """'apt_pkg', 'dpkg' or None: the comparator that compare() will use."""
    if apt_pkg is not None:
        return "apt_pkg"
    return "dpkg" if _dpkg_available() else None


_DPKG = None


def _dpkg_available():
    global _DPKG
    if _DPKG is None:
        try:
            _DPKG = subprocess.run(["dpkg", "--version"], timeout=2, check=False,
                                   stdout=subprocess.DEVNULL,
                                   stderr=subprocess.DEVNULL).returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            _DPKG = False
    return _DPKG


def valid(version):
    """dpkg's parseversion rules, except signed epochs (see STRICTER_THAN_DPKG)."""
    if not isinstance(version, str):
        return False
    text = version.strip(" \t\n\v\f\r")
    if not text:
        return False                       # version string is empty
    if any(c in " \t\n\v\f\r" for c in text):
        return False                       # embedded spaces
    if not text.isascii():
        return False
    colon = text.find(":")
    if colon >= 0:
        epoch = text[:colon]
        if not epoch or not _EPOCH.fullmatch(epoch):
            return False                   # epoch empty, signed or not a number
        number = int(epoch)
        if number < 0 or number > INT_MAX:
            return False                   # negative or too big
        text = text[colon + 1:]
        if not text:
            return False                   # nothing after colon
    hyphen = text.rfind("-")
    upstream, revision = (text[:hyphen], text[hyphen + 1:]) if hyphen >= 0 else (text, None)
    if revision is not None and not revision:
        return False                       # revision number is empty
    if not upstream:
        return False                       # upstream version is empty
    if not upstream[0].isdigit():
        return False                       # does not start with digit
    if not _UPSTREAM_OK.fullmatch(upstream):
        return False
    if revision is not None and not _REVISION_OK.fullmatch(revision):
        return False
    return True


def compare(left, right):
    """Negative, zero or positive, like cmp(). Raises ComparatorUnavailable."""
    if apt_pkg is not None:
        return apt_pkg.version_compare(left, right)
    if not _dpkg_available():
        raise ComparatorUnavailable("neither apt_pkg nor dpkg is available")
    for op, sign in (("lt", -1), ("eq", 0)):
        code = subprocess.run(["dpkg", "--compare-versions", left, op, right], timeout=2,
                              check=False, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL).returncode
        if code not in (0, 1):
            raise ComparatorUnavailable("dpkg comparison failed")
        if code == 0:
            return sign
    return 1
