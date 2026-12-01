"""Trusted core configuration (core.toml), strict and minimal.

This is the only source of work urgency. Nothing inside a spool manifest can
raise its own class (architecture v0.3 §9.5). It will be absorbed by the
versioned policy configuration later.
"""
from dataclasses import dataclass, field
import hashlib
from pathlib import Path
import re
import tomllib

from vulnmon.common.spool import (
    DEFAULT_MAX_MESSAGE_BYTES, DEFAULT_MAX_QUARANTINE_BYTES, DEFAULT_MAX_QUARANTINE_FILES,
)

INTELLIGENCE, INVENTORY, RECEIPTS = "intelligence", "inventory", "receipts"
# Spools the core CONSUMES. The delivery spool, which the core produces, is [delivery].
SPOOL_KINDS = {INTELLIGENCE: "advisory.revision", INVENTORY: "inventory.snapshot",
               RECEIPTS: "delivery.receipt"}
PRIORITIES = ("P0", "P1")
CHANNEL = re.compile(r"[a-z][a-z0-9_-]{0,31}")


class ConfigError(ValueError):
    pass


@dataclass(frozen=True)
class SpoolConfig:
    name: str
    path: Path
    producers: frozenset
    owner_uids: frozenset | None = None
    max_message_bytes: int = DEFAULT_MAX_MESSAGE_BYTES
    claim_window: int = 32
    max_quarantine_files: int = DEFAULT_MAX_QUARANTINE_FILES
    max_quarantine_bytes: int = DEFAULT_MAX_QUARANTINE_BYTES

    @property
    def kind(self):
        return SPOOL_KINDS[self.name]


PROVENANCE_METHODS = ("distro_archive", "third_party_apt", "upstream_build",
                      "container_image", "unknown")
TRUST_LEVELS = ("fixture", "authenticated")
SOURCE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")


@dataclass(frozen=True)
class SourceConfig:
    """Step 6 §9: a source is authoritative only for the builds listed here."""
    name: str
    vendor: str                 # distribution vendor whose builds it speaks for
    provenance: frozenset       # build provenance methods it is authoritative for
    trust: str                  # "fixture": synthetic local input only


@dataclass(frozen=True)
class SchedulerConfig:
    batch_size: int = 100
    budget_seconds: float = 50.0
    evaluation_budget_seconds: float = 2.0   # per correlation batch (R-14)
    urgent_ratio: int = 8
    normal_ratio: int = 4
    max_wait_normal: float = 300.0
    max_wait_bulk: float = 1800.0


@dataclass(frozen=True)
class DeliveryConfig:
    """Step 5 design note §4: trusted routing and retry rules (core -> notify)."""
    path: Path
    routes: dict                       # priority -> tuple of channels
    retry_seconds: tuple = (60, 300, 900)
    max_attempts: int = 4
    receipt_timeout_seconds: float = 300.0
    ack_timeout_seconds: float = 900.0
    deliver_within_seconds: tuple = (("urgent", 600.0), ("normal", 86400.0))

    def route(self, priority):
        """[(channel, class, deliver_within_seconds)] for a priority; [] = report-only."""
        cls = "urgent" if priority == "P0" else "normal"
        within = dict(self.deliver_within_seconds)[cls]
        return [(channel, cls, within) for channel in self.routes.get(priority, ())]


@dataclass(frozen=True)
class ReportConfig:
    """Step 5 design note §8: sanitized snapshots for vulnctl and the watchdog."""
    path: Path
    interval_seconds: float = 60.0
    max_age_seconds: float = 900.0
    keep: int = 24
    max_findings: int = 50_000


@dataclass(frozen=True)
class CoreConfig:
    spools: dict = field(default_factory=dict)
    urgent_sources: frozenset = frozenset()
    crown_jewels: frozenset = frozenset()   # {(ecosystem, package)}
    scheduler: SchedulerConfig = SchedulerConfig()
    sha256: str = ""
    delivery: DeliveryConfig | None = None
    reports: ReportConfig | None = None
    sources: dict = field(default_factory=dict)   # name -> SourceConfig; unlisted = untrusted


def _keys(table, where, required=(), optional=()):
    if not isinstance(table, dict):
        raise ConfigError(f"{where} must be a table")
    missing = set(required) - table.keys()
    unknown = table.keys() - set(required) - set(optional)
    if missing or unknown:
        raise ConfigError(f"{where}: missing {sorted(missing)}; unknown {sorted(unknown)}")


def _strings(value, where):
    if not isinstance(value, list) or not all(isinstance(v, str) and v.strip() for v in value):
        raise ConfigError(f"{where} must be a list of non-empty strings")
    return frozenset(value)


def _int(value, where, low, high):
    if type(value) is not int or not low <= value <= high:
        raise ConfigError(f"{where} must be an integer in [{low}, {high}]")
    return value


def _seconds(value, where, low, high):
    if type(value) not in (int, float) or not low <= value <= high:
        raise ConfigError(f"{where} must be a number in [{low}, {high}]")
    return float(value)


def parse(data, base=Path("."), sha256=""):
    _keys(data, "config", (), ("spools", "urgency", "scheduler", "delivery", "reports",
                               "sources"))
    spools = {}
    spool_tables = data.get("spools", {})
    _keys(spool_tables, "spools", (), tuple(SPOOL_KINDS))
    for name, table in spool_tables.items():
        where = f"spools.{name}"
        _keys(table, where, ("path", "producers"), ("owner_uids", "max_message_bytes",
                                                     "claim_window", "max_quarantine_files",
                                                     "max_quarantine_bytes"))
        if not isinstance(table["path"], str) or not table["path"]:
            raise ConfigError(f"{where}.path must be a string")
        uids = table.get("owner_uids")
        if uids is not None:
            if not isinstance(uids, list) or not uids:
                raise ConfigError(f"{where}.owner_uids must be a non-empty list")
            uids = frozenset(_int(u, f"{where}.owner_uids", 0, 2**32 - 1) for u in uids)
        spools[name] = SpoolConfig(
            name, (base / table["path"]).resolve(), _strings(table["producers"], f"{where}.producers"),
            uids, _int(table.get("max_message_bytes", DEFAULT_MAX_MESSAGE_BYTES),
                       f"{where}.max_message_bytes", 1024, DEFAULT_MAX_MESSAGE_BYTES),
            _int(table.get("claim_window", 32), f"{where}.claim_window", 1, 1000),
            _int(table.get("max_quarantine_files", DEFAULT_MAX_QUARANTINE_FILES),
                 f"{where}.max_quarantine_files", 2, 10**6),
            _int(table.get("max_quarantine_bytes", DEFAULT_MAX_QUARANTINE_BYTES),
                 f"{where}.max_quarantine_bytes", 1024, 2**40))
    urgency = data.get("urgency", {})
    _keys(urgency, "urgency", (), ("urgent_sources", "crown_jewels"))
    jewels = set()
    jewel_list = urgency.get("crown_jewels", [])
    if not isinstance(jewel_list, list):
        raise ConfigError("urgency.crown_jewels must be a list")
    for item in jewel_list:
        _keys(item, "urgency.crown_jewels[]", ("ecosystem", "package"))
        _strings([item["ecosystem"], item["package"]], "urgency.crown_jewels[]")
        jewels.add((item["ecosystem"], item["package"]))
    sched = data.get("scheduler", {})
    _keys(sched, "scheduler", (), ("batch_size", "budget_seconds", "urgent_ratio",
                                   "normal_ratio", "max_wait_seconds",
                                   "evaluation_budget_seconds"))
    waits = sched.get("max_wait_seconds", {})
    _keys(waits, "scheduler.max_wait_seconds", (), ("normal", "bulk"))
    defaults = SchedulerConfig()
    scheduler = SchedulerConfig(
        batch_size=_int(sched.get("batch_size", defaults.batch_size), "scheduler.batch_size", 1, 500),
        budget_seconds=_seconds(sched.get("budget_seconds", defaults.budget_seconds),
                                "scheduler.budget_seconds", 1, 3600),
        evaluation_budget_seconds=_seconds(
            sched.get("evaluation_budget_seconds", defaults.evaluation_budget_seconds),
            "scheduler.evaluation_budget_seconds", 0.01, 60),
        urgent_ratio=_int(sched.get("urgent_ratio", defaults.urgent_ratio),
                          "scheduler.urgent_ratio", 1, 1000),
        normal_ratio=_int(sched.get("normal_ratio", defaults.normal_ratio),
                          "scheduler.normal_ratio", 1, 1000),
        max_wait_normal=_seconds(waits.get("normal", defaults.max_wait_normal),
                                 "scheduler.max_wait_seconds.normal", 1, 86400),
        max_wait_bulk=_seconds(waits.get("bulk", defaults.max_wait_bulk),
                               "scheduler.max_wait_seconds.bulk", 1, 7 * 86400))
    return CoreConfig(spools, _strings(urgency.get("urgent_sources", []), "urgency.urgent_sources"),
                      frozenset(jewels), scheduler, sha256,
                      _delivery(data["delivery"], base) if "delivery" in data else None,
                      _reports(data["reports"], base) if "reports" in data else None,
                      _sources(data.get("sources", {})))


def _sources(tables):
    _keys(tables, "sources", (), tuple(tables))
    result = {}
    for name, table in tables.items():
        where = f"sources.{name}"
        if not SOURCE_NAME.fullmatch(name):
            raise ConfigError(f"{where}: invalid source name")
        _keys(table, where, ("authority", "trust"))
        authority = table["authority"]
        _keys(authority, f"{where}.authority", ("vendor", "provenance"))
        vendor = authority["vendor"]
        if not isinstance(vendor, str) or not vendor.strip():
            raise ConfigError(f"{where}.authority.vendor must be a non-empty string")
        provenance = _strings(authority["provenance"], f"{where}.authority.provenance")
        if not provenance or not provenance <= set(PROVENANCE_METHODS) or "unknown" in provenance:
            raise ConfigError(f"{where}.authority.provenance: non-empty subset of "
                              f"{[m for m in PROVENANCE_METHODS if m != 'unknown']}")
        if table["trust"] not in TRUST_LEVELS:
            raise ConfigError(f"{where}.trust must be one of {TRUST_LEVELS}")
        result[name] = SourceConfig(name, vendor, provenance, table["trust"])
    return result


def _path(value, where, base):
    if not isinstance(value, str) or not value:
        raise ConfigError(f"{where} must be a non-empty string")
    return (base / value).resolve()


def _delivery(table, base):
    _keys(table, "delivery", ("path", "routes"),
          ("retry_seconds", "max_attempts", "receipt_timeout_seconds", "ack_timeout_seconds",
           "deliver_within_seconds"))
    routes = table["routes"]
    _keys(routes, "delivery.routes", (), PRIORITIES)
    parsed = {}
    for priority, channels in routes.items():
        channels = _strings(channels, f"delivery.routes.{priority}")
        if not channels or not all(CHANNEL.fullmatch(c) for c in channels):
            raise ConfigError(f"delivery.routes.{priority}: channels must match {CHANNEL.pattern}")
        parsed[priority] = tuple(sorted(channels))
    retry = table.get("retry_seconds", [60, 300, 900])
    if not isinstance(retry, list) or not retry:
        raise ConfigError("delivery.retry_seconds must be a non-empty list")
    retry = tuple(_seconds(v, "delivery.retry_seconds[]", 1, 86400) for v in retry)
    within = table.get("deliver_within_seconds", {})
    _keys(within, "delivery.deliver_within_seconds", (), ("urgent", "normal"))
    defaults = dict(DeliveryConfig.deliver_within_seconds)
    return DeliveryConfig(
        _path(table["path"], "delivery.path", base), parsed, retry,
        _int(table.get("max_attempts", 4), "delivery.max_attempts", 1, 100),
        _seconds(table.get("receipt_timeout_seconds", 300), "delivery.receipt_timeout_seconds",
                 10, 86400),
        _seconds(table.get("ack_timeout_seconds", 900), "delivery.ack_timeout_seconds", 10, 86400),
        tuple((cls, _seconds(within.get(cls, defaults[cls]),
                             f"delivery.deliver_within_seconds.{cls}", 10, 7 * 86400))
              for cls in ("urgent", "normal")))


def _reports(table, base):
    _keys(table, "reports", ("path",),
          ("interval_seconds", "max_age_seconds", "keep", "max_findings"))
    return ReportConfig(
        _path(table["path"], "reports.path", base),
        _seconds(table.get("interval_seconds", 60), "reports.interval_seconds", 1, 86400),
        _seconds(table.get("max_age_seconds", 900), "reports.max_age_seconds", 10, 7 * 86400),
        _int(table.get("keep", 24), "reports.keep", 1, 10_000),
        _int(table.get("max_findings", 50_000), "reports.max_findings", 1, 10_000_000))


def load(path):
    path = Path(path)
    raw = path.read_bytes()
    try:
        data = tomllib.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise ConfigError(f"{path}: {exc}") from exc
    return parse(data, path.parent, hashlib.sha256(raw).hexdigest())
