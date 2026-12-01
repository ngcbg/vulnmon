"""Core consumer side of spool protocol v2 (design notes step 3 §4, step 4 §3).

The core keeps a bounded window of claimed messages per spool and refills it
from ``new/`` only when it runs low, so a large backlog is not rescanned on
every scheduler step. Each public step is bounded: one lock unit for
intelligence intake, and one lock unit per staging batch for inventory. A
message is archived only after its receipt has committed; quarantine follows a
committed 'rejected' receipt. Transient errors propagate to the scheduler and
leave the claim in ``claim/`` for the next attempt or run.
"""
from dataclasses import dataclass

from vulnmon import inventoryd, inteld
from vulnmon.common import receipts
from vulnmon.common.contracts import ContractError, canonical
from vulnmon.common.spool import InvalidMessage, Spool, SpoolFull, claim_base
from .config import INTELLIGENCE, INVENTORY, RECEIPTS, CoreConfig
from .persistence.interface import MessageMeta, ReceiptConflict

STAGE_BATCH_SIZE = 500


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
            name: Spool(c.path, max_message_bytes=c.max_message_bytes, expected_uids=c.owner_uids,
                        max_quarantine_files=c.max_quarantine_files,
                        max_quarantine_bytes=c.max_quarantine_bytes)
            for name, c in config.spools.items()}
        self.stage_batch_size = stage_batch_size
        self.skip = set()          # (spool, claim_base) skipped for the rest of this run
        self._staging = None       # in-memory cache of the inventory message being staged

    # -- discovery ---------------------------------------------------------

    def oldest(self, spool_name):
        """Oldest claimed entry not skipped in this run; refills the claim window."""
        spool = self.spools.get(spool_name)
        if spool is None:
            return None
        window = self.config.spools[spool_name].claim_window
        skipped = sum(1 for name, _ in self.skip if name == spool_name)

        def active():
            return [c for c in spool.claims(window + skipped)
                    if (spool_name, claim_base(c.name)) not in self.skip]
        claims = active()
        if len(claims) < max(1, window // 2):
            for entry in spool.scan(window - len(claims)):
                spool.claim(entry)
            claims = active()
        return claims[0] if claims else None

    # -- shared handling ---------------------------------------------------

    def _quarantine(self, spool_name, entry, reason, private_sha256=None):
        self.store.alert("intake", f"{spool_name}/{entry.name}", reason)
        try:
            self.spools[spool_name].quarantine(entry, reason, private_sha256)
        except SpoolFull:
            self.store.alert("intake", f"{spool_name}/{entry.name}",
                             "quarantine full; poison entry left in claim/")
            self.skip.add((spool_name, claim_base(entry.name)))
        return {"outcome": "quarantined", "reason": str(reason)}

    def _ack(self, spool_name, message):
        self.spools[spool_name].archive(message)

    def _read(self, spool_name, entry):
        """Return (message, meta, outcome); outcome is set when the entry is settled."""
        cfg = self.config.spools[spool_name]
        try:
            message = self.spools[spool_name].read(entry, kinds={cfg.kind},
                                                   producers=cfg.producers)
        except InvalidMessage as exc:
            return None, None, self._quarantine(spool_name, entry, f"invalid message: {exc}")
        meta = MessageMeta(spool_name, message.message_id, message.kind, message.producer,
                           message.content_sha256, message.raw_sha256)
        try:
            receipt = self.store.receipt(meta)
        except ReceiptConflict as exc:
            return message, meta, self._quarantine(spool_name, entry, str(exc),
                                                   message.raw_sha256)
        if receipt is not None:
            # Committed earlier; an interrupted archive or quarantine is completed now.
            if receipt["result"] == "rejected":
                return message, meta, self._quarantine(spool_name, entry,
                                                       f"rejected: {receipt['detail']}",
                                                       message.raw_sha256)
            self._ack(spool_name, message)
            return message, meta, {"outcome": "replayed", "result": receipt["result"]}
        return message, meta, None

    def _reject(self, spool_name, entry, meta, exc, private_sha256=None):
        if isinstance(exc, ReceiptConflict):
            return self._quarantine(spool_name, entry, str(exc), private_sha256)
        self.store.reject(meta, str(exc))
        return {**self._quarantine(spool_name, entry, f"rejected: {exc}", private_sha256),
                "outcome": "rejected"}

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
            return self._reject(INTELLIGENCE, entry, meta, exc, message.raw_sha256)
        self._ack(INTELLIGENCE, message)
        return {"outcome": result["result"], **{k: v for k, v in result.items() if k != "result"}}

    # -- delivery receipts (step 5 design note §7) -------------------------

    def step_receipt(self, entry):
        message, meta, settled = self._read(RECEIPTS, entry)
        if settled is not None:
            return settled
        try:
            if self.config.delivery is None:
                raise ContractError("delivery is not configured")
            receipt = receipts.validate(message.payload)
            result = self.store.accept_delivery_receipt(meta, receipt, self.config.delivery)
        except ContractError as exc:   # unknown or mismatched attempt: forged or stale
            return self._reject(RECEIPTS, entry, meta, exc, message.raw_sha256)
        self._ack(RECEIPTS, message)
        return {"outcome": result["result"], **{k: v for k, v in result.items() if k != "result"}}

    # -- inventory ---------------------------------------------------------

    def step_inventory(self, entry):
        cache = self._staging
        if cache is None or claim_base(cache.name) != claim_base(entry.name) \
                or cache.published_ns != entry.mtime_ns:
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
            return self._reject(INVENTORY, entry, cache.meta, exc, cache.message.raw_sha256)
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
            return self._reject(INVENTORY, entry, meta, exc, message.raw_sha256)
        if state["final"]:
            self._ack(INVENTORY, message)
            return {"outcome": state["result"],
                    **{k: v for k, v in state.items() if k not in ("final", "result")}}
        # Keyed by the private name: read() privatized the claim (protocol v2.1).
        self._staging = _Staging(message.name, message.published_ns, message, meta, snapshot,
                                 state["generation"], state["staged_through"],
                                 state["expected_count"])
        return {"outcome": "staging", "generation": state["generation"],
                "staged_through": state["staged_through"]}
