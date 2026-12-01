"""Ubuntu package applicability with configured source authority (step 6 §9, §10).

A source is authoritative only if it is listed in ``[sources]`` of core.toml,
and only for builds of its configured distribution vendor. Version semantics
come from apt_pkg (dpkg fallback) via ``versions``.
"""
from dataclasses import dataclass
from enum import Enum

from . import versions


class Applicability(str, Enum):
    UNKNOWN = "unknown"
    AFFECTED = "affected"
    NOT_AFFECTED = "not_affected"
    FIXED = "fixed"


@dataclass(frozen=True)
class Match:
    applicability: Applicability
    reason: str
    comparator: str | None = None   # 'apt_pkg' / 'dpkg' when versions were compared


def evaluate(component, advisory, sources):
    unknown = Applicability.UNKNOWN
    source = sources.get(advisory["source"])
    if source is None:
        return Match(unknown, "source not trusted (not configured in [sources])")
    if component["ecosystem"] != "deb" or advisory["ecosystem"] != "deb":
        return Match(unknown, "unsupported ecosystem")
    # v1 inventory: origin names the distribution vendor of the build. Step 6b
    # replaces this with explicit provenance checked against source.provenance.
    if component["origin"] != source.vendor or advisory["origin"] != source.vendor:
        return Match(unknown, "source not authoritative for this build's origin")
    if (component["os_release"] != advisory["os_release"]
            or advisory["architecture"] not in ("all", component["architecture"])):
        return Match(unknown, "unmatched release or architecture")
    version = component["version"]
    lower = advisory["affected_from"]
    fixed = advisory["fixed_version"]
    for value in (version, lower, fixed):
        if value is not None and not versions.valid(value):
            return Match(unknown, "invalid Debian version")
    comparator = versions.method()
    try:
        if lower is not None and fixed is not None and versions.compare(lower, fixed) >= 0:
            return Match(unknown, "inconsistent advisory bounds", comparator)
        if advisory["status"] == "unknown":
            return Match(unknown, "source status unknown")
        if advisory["status"] == "not_affected":
            return Match(Applicability.NOT_AFFECTED, "explicit source non-applicability")
        if lower is not None and versions.compare(version, lower) < 0:
            return Match(Applicability.NOT_AFFECTED, "below explicit affected range", comparator)
        if fixed is not None and versions.compare(version, fixed) >= 0:
            return Match(Applicability.FIXED, "at or above distro fixed build", comparator)
        return Match(Applicability.AFFECTED, "within source-asserted affected range",
                     comparator if (lower or fixed) else None)
    except (versions.ComparatorUnavailable, OSError, ValueError) as exc:
        return Match(unknown, f"version comparator unavailable or failed: {exc}")


def reconcile(component, advisories, sources):
    matches = [evaluate(component, advisory, sources) for advisory in advisories]
    statuses = {match.applicability for match in matches}
    if len(statuses) != 1:
        return Match(Applicability.UNKNOWN, "conflicting or unresolved evidence")
    if not matches:
        return Match(Applicability.UNKNOWN, "no evidence")
    comparators = {m.comparator for m in matches if m.comparator}
    return Match(matches[0].applicability,
                 "; ".join(sorted({match.reason for match in matches})),
                 ",".join(sorted(comparators)) or None)
