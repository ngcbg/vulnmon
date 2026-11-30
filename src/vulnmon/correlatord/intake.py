"""Core consumer side of the spool protocol (design note §4).

Each public step is bounded: one lock unit for intelligence intake, and one
lock unit per staging batch for inventory. A message is acknowledged only after
its receipt has committed; quarantine follows a committed 'rejected' receipt.
Transient errors propagate to the scheduler and leave the entry in ``new/``.
"""
from dataclasses import dataclass

from vulnmon import inventoryd, inteld
from vulnmon.common.contracts import ContractError, canonical
from vulnmon.common.spool import InvalidMessage, Spool, SpoolConflict, SpoolFull
from .config import INTELLIGENCE, INVENTORY, CoreConfig
from .persistence.interface import MessageMeta, ReceiptConflict

STAGE_BATCH_SIZE = 500
SCAN_LIMIT = 256


def observation_row(component):
    return (component["asset_id"], component["component_id"], component["ecosystem"],
            component.get("source_package", component["name"]), canonical(component))


@dataclass
class _Staging:
    name: str
    published_ns: int
    message: object
    meta: MessageMeta
    snapshot: dict
    generation: int
    staged_through: int
    expected_count: int


class Intake:
    def __init__(self, store, core, config: CoreConfig, *, spools=None,
                 stage_batch_size=STAGE_BATCH_SIZE):
        self.store = store
        self.core = core
        self.config = config
        self.spools = spools if spools is not None else {
            name: Spool(c.path, max_message_bytes=c.max_message_bytes, expected_uids=c.owner_uids)
            for name, c in config.spools.items()}
        self.stage_batch_size = stage_batch_size
        self.skip = set()          # (spool, entry name) skipped for the rest of this run
        self._staging = None       # in-memory cache of the inventory message being staged

    # -- discovery ---------------------------------------------------------

    def oldest(self, spool_name):
        spool = self.spools.get(spool_name)
        if spool is None:
            return None
        for entry in spool.scan(SCAN_LIMIT):
            if (spool_name, entry.name) not in self.skip:
                return entry
        return None

    # -- shared handling ---------------------------------------------------

    def _quarantine(self, spool_name, entry, reason):
        self.store.alert("intake", f"{spool_name}/{entry.name}", reason)
        try:
            self.spools[spool_name].quarantine(entry, reason)
        except SpoolFull:
            self.store.alert("intake", f"{spool_name}/{entry.name}",
                             "quarantine full; poison entry left in new/")
            self.skip.add((spool_name, entry.name))
        return {"outcome": "quarantined", "reason": str(reason)}

    def _ack(self, spool_name, message):
        try:
            self.spools[spool_name].acknowledge(message)
        except SpoolConflict:
            # Replaced after reading; the next read meets the receipt and quarantines it.
            pass

    def _read(self, spool_name, entry):
        """Return (message, meta, outcome); outcome is set when the entry is settled."""
        cfg = self.config.spools[spool_name]
        try:
            message = self.spools[spool_name].read(entry, kinds={cfg.kind},
                                                   producers=cfg.producers)
        except InvalidMessage as exc:
            return None, None, self._quarantine(spool_name, entry, f"invalid message: {exc}")
        meta = MessageMeta(spool_name, message.message_id, message.kind, message.producer,
                           message.content_sha256)
        try:
            receipt = self.store.receipt(meta)
        except ReceiptConflict as exc:
            return message, meta, self._quarantine(spool_name, entry, str(exc))
        if receipt is not None:
            # Committed earlier; an interrupted ack or quarantine is completed now.
            if receipt["result"] == "rejected":
                return message, meta, self._quarantine(spool_name, entry,
                                                       f"rejected: {receipt['detail']}")
            self._ack(spool_name, message)
            return message, meta, {"outcome": "replayed", "result": receipt["result"]}
        return message, meta, None

    def _reject(self, spool_name, entry, meta, exc):
        if isinstance(exc, ReceiptConflict):
            return self._quarantine(spool_name, entry, str(exc))
        self.store.reject(meta, str(exc))
        return {**self._quarantine(spool_name, entry, f"rejected: {exc}"), "outcome": "rejected"}

    # -- intelligence ------------------------------------------------------

    def step_intelligence(self, entry):
        message, meta, settled = self._read(INTELLIGENCE, entry)
        if settled is not None:
            return settled
        try:
            advisory = inteld.validate(message.payload)
            result = self.store.accept_advisory(meta, advisory,
                                                self.core.classify_advisory(advisory))
        except ContractError as exc:
            return self._reject(INTELLIGENCE, entry, meta, exc)
        self._ack(INTELLIGENCE, message)
        return {"outcome": result["result"], **{k: v for k, v in result.items() if k != "result"}}

    # -- inventory ---------------------------------------------------------

    def step_inventory(self, entry):
        cache = self._staging
        if cache is None or cache.name != entry.name or cache.published_ns != entry.mtime_ns:
            self._staging = None
            return self._begin_inventory(entry)
        if cache.staged_through < cache.expected_count:
            start = cache.staged_through
            rows = [observation_row(c) for c in
                    cache.snapshot["components"][start:start + self.stage_batch_size]]
            cache.staged_through = self.store.stage_batch(cache.generation, start, rows)
            return {"outcome": "staged", "generation": cache.generation,
                    "staged_through": cache.staged_through}
        self._staging = None
        try:
            result = self.store.activate_generation(
                cache.meta, cache.generation, self.core.classify_generation(cache.snapshot))
        except ContractError as exc:
            return self._reject(INVENTORY, entry, cache.meta, exc)
        self._ack(INVENTORY, cache.message)
        return {"outcome": result["result"], **{k: v for k, v in result.items() if k != "result"}}

    def _begin_inventory(self, entry):
        message, meta, settled = self._read(INVENTORY, entry)
        if settled is not None:
            return settled
        try:
            snapshot = inventoryd.validate(message.payload)
            state = self.store.begin_generation(meta, snapshot)
        except ContractError as exc:
            return self._reject(INVENTORY, entry, meta, exc)
        if state["final"]:
            self._ack(INVENTORY, message)
            return {"outcome": state["result"],
                    **{k: v for k, v in state.items() if k not in ("final", "result")}}
        self._staging = _Staging(entry.name, message.published_ns, message, meta, snapshot,
                                 state["generation"], state["staged_through"],
                                 state["expected_count"])
        return {"outcome": "staging", "generation": state["generation"],
                "staged_through": state["staged_through"]}
