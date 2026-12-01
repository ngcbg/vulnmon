"""Notify worker configuration (notify.toml), strict like core.toml."""
from dataclasses import dataclass
import hashlib
from pathlib import Path
import tomllib

from vulnmon.correlatord.config import (
    CHANNEL, ConfigError, _int, _keys, _path, _seconds, _strings,
)

PROVIDERS = ("fake",)


@dataclass(frozen=True)
class ChannelConfig:
    name: str
    provider: str
    timeout_seconds: float = 10.0
    fixture: Path | None = None       # FakeProvider behaviour
    calls_log: Path | None = None     # FakeProvider: one line per provider call (tests)


@dataclass(frozen=True)
class NotifyConfig:
    delivery_path: Path               # consumed: core -> notify
    producers: frozenset
    owner_uids: frozenset | None
    receipts_path: Path               # published: notify -> core
    journal_path: Path
    channels: dict
    budget_seconds: float = 50.0
    sha256: str = ""


def parse(data, base=Path("."), sha256=""):
    _keys(data, "config", ("delivery", "receipts", "journal", "channels"), ("worker",))
    delivery = data["delivery"]
    _keys(delivery, "delivery", ("path", "producers"), ("owner_uids",))
    uids = delivery.get("owner_uids")
    if uids is not None:
        if not isinstance(uids, list) or not uids:
            raise ConfigError("delivery.owner_uids must be a non-empty list")
        uids = frozenset(_int(u, "delivery.owner_uids", 0, 2**32 - 1) for u in uids)
    _keys(data["receipts"], "receipts", ("path",))
    _keys(data["journal"], "journal", ("path",))
    channels = {}
    _keys(data["channels"], "channels", (), tuple(data["channels"]))
    for name, table in data["channels"].items():
        where = f"channels.{name}"
        if not CHANNEL.fullmatch(name):
            raise ConfigError(f"{where}: channel names must match {CHANNEL.pattern}")
        _keys(table, where, ("provider",), ("timeout_seconds", "fixture", "calls_log"))
        if table["provider"] not in PROVIDERS:
            raise ConfigError(f"{where}.provider must be one of {PROVIDERS}")
        channels[name] = ChannelConfig(
            name, table["provider"],
            _seconds(table.get("timeout_seconds", 10), f"{where}.timeout_seconds", 1, 300),
            _path(table["fixture"], f"{where}.fixture", base) if "fixture" in table else None,
            _path(table["calls_log"], f"{where}.calls_log", base) if "calls_log" in table else None)
    worker = data.get("worker", {})
    _keys(worker, "worker", (), ("budget_seconds",))
    return NotifyConfig(
        _path(delivery["path"], "delivery.path", base),
        _strings(delivery["producers"], "delivery.producers"), uids,
        _path(data["receipts"]["path"], "receipts.path", base),
        _path(data["journal"]["path"], "journal.path", base), channels,
        _seconds(worker.get("budget_seconds", 50), "worker.budget_seconds", 1, 3600), sha256)


def load(path):
    path = Path(path)
    raw = path.read_bytes()
    try:
        data = tomllib.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise ConfigError(f"{path}: {exc}") from exc
    return parse(data, path.parent, hashlib.sha256(raw).hexdigest())
