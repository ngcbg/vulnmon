"""Trusted core configuration (core.toml), strict and minimal.

This is the only source of work urgency. Nothing inside a spool manifest can
raise its own class (architecture v0.3 §9.5). It will be absorbed by the
versioned policy configuration later.
"""
from dataclasses import dataclass, field
import hashlib
from pathlib import Path
import tomllib

from vulnmon.common.spool import (
    DEFAULT_MAX_MESSAGE_BYTES, DEFAULT_MAX_QUARANTINE_BYTES, DEFAULT_MAX_QUARANTINE_FILES,
)

INTELLIGENCE, INVENTORY = "intelligence", "inventory"
SPOOL_KINDS = {INTELLIGENCE: "advisory.revision", INVENTORY: "inventory.snapshot"}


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


@dataclass(frozen=True)
class SchedulerConfig:
    batch_size: int = 100
    budget_seconds: float = 50.0
    urgent_ratio: int = 8
    normal_ratio: int = 4
    max_wait_normal: float = 300.0
    max_wait_bulk: float = 1800.0


@dataclass(frozen=True)
class CoreConfig:
    spools: dict = field(default_factory=dict)
    urgent_sources: frozenset = frozenset()
    crown_jewels: frozenset = frozenset()   # {(ecosystem, package)}
    scheduler: SchedulerConfig = SchedulerConfig()
    sha256: str = ""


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
    _keys(data, "config", (), ("spools", "urgency", "scheduler"))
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
                                   "normal_ratio", "max_wait_seconds"))
    waits = sched.get("max_wait_seconds", {})
    _keys(waits, "scheduler.max_wait_seconds", (), ("normal", "bulk"))
    defaults = SchedulerConfig()
    scheduler = SchedulerConfig(
        batch_size=_int(sched.get("batch_size", defaults.batch_size), "scheduler.batch_size", 1, 500),
        budget_seconds=_seconds(sched.get("budget_seconds", defaults.budget_seconds),
                                "scheduler.budget_seconds", 1, 3600),
        urgent_ratio=_int(sched.get("urgent_ratio", defaults.urgent_ratio),
                          "scheduler.urgent_ratio", 1, 1000),
        normal_ratio=_int(sched.get("normal_ratio", defaults.normal_ratio),
                          "scheduler.normal_ratio", 1, 1000),
        max_wait_normal=_seconds(waits.get("normal", defaults.max_wait_normal),
                                 "scheduler.max_wait_seconds.normal", 1, 86400),
        max_wait_bulk=_seconds(waits.get("bulk", defaults.max_wait_bulk),
                               "scheduler.max_wait_seconds.bulk", 1, 7 * 86400))
    return CoreConfig(spools, _strings(urgency.get("urgent_sources", []), "urgency.urgent_sources"),
                      frozenset(jewels), scheduler, sha256)


def load(path):
    path = Path(path)
    raw = path.read_bytes()
    try:
        data = tomllib.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise ConfigError(f"{path}: {exc}") from exc
    return parse(data, path.parent, hashlib.sha256(raw).hexdigest())
