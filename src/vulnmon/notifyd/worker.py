"""``vulnmon-notify run``: one bounded pass over the delivery spool.

Order per run: (1) publish receipts journaled but not yet published, (2)
deliver claimed or new envelopes, (3) poll open attempts for later outcomes
(delivered, acknowledged). One run at a time: the journal lock is taken
without waiting, and a busy lock ends the run as "busy".
"""
from datetime import datetime, timezone
import fcntl
import time

from vulnmon.common import delivery, receipts
from vulnmon.common.contracts import ContractError
from vulnmon.common.spool import InvalidMessage, Spool, SpoolError, make_manifest
from .journal import Journal
from .providers import ProviderTimeout, provider_for

PRODUCER = "notify"
CLAIM_WINDOW = 32


def utc_now(clock):
    return datetime.fromtimestamp(clock(), timezone.utc).isoformat(
        timespec="microseconds").replace("+00:00", "Z")


class Notify:
    def __init__(self, config, *, clock=time.time, monotonic=time.monotonic,
                 delivery_spool=None, receipt_spool=None, providers=None):
        self.config = config
        self.clock = clock
        self.monotonic = monotonic
        self.delivery_spool = delivery_spool or Spool(config.delivery_path,
                                                      expected_uids=config.owner_uids)
        self.receipt_spool = receipt_spool or Spool(config.receipts_path)
        self.providers = providers or {name: provider_for(c) for name, c in config.channels.items()}

    def run(self, budget_seconds=None, max_steps=None):
        budget = self.config.budget_seconds if budget_seconds is None else budget_seconds
        deadline = self.monotonic() + budget
        summary = {"delivered": 0, "receipts_published": 0, "quarantined": 0, "polled": 0,
                   "ambiguous_after_crash": 0, "errors": [], "stop": "idle",
                   "config_sha256": self.config.sha256}
        lock_path = self.config.journal_path.with_name(self.config.journal_path.name + ".lock")
        lock_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with open(lock_path, "a") as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                summary["stop"] = "busy"
                return summary
            journal = Journal(self.config.journal_path)
            try:
                self._run(journal, deadline, max_steps, summary)
            finally:
                journal.close()
        return summary

    def _run(self, journal, deadline, max_steps, summary):
        self._publish_pending(journal, summary)
        steps = 0
        skip = set()
        while True:
            if max_steps is not None and steps >= max_steps:
                summary["stop"] = "max_steps"
                return
            if self.monotonic() >= deadline:
                summary["stop"] = "budget"
                return
            entry = self._next(skip)
            if entry is None:
                break
            steps += 1
            try:
                self._deliver(journal, entry, summary)
            except (OSError, SpoolError) as exc:   # transient: leave the claim for next run
                skip.add(entry.name)
                summary["errors"].append(f"{entry.name}: {exc!r}")
        self._poll(journal, summary)

    def _next(self, skip):
        claims = [c for c in self.delivery_spool.claims(CLAIM_WINDOW + len(skip))
                  if c.name not in skip]
        if not claims:
            for entry in self.delivery_spool.scan(CLAIM_WINDOW):
                self.delivery_spool.claim(entry)
            claims = [c for c in self.delivery_spool.claims(CLAIM_WINDOW + len(skip))
                      if c.name not in skip]
        return claims[0] if claims else None

    def _deliver(self, journal, entry, summary):
        try:
            message = self.delivery_spool.read(entry, kinds={delivery.KIND},
                                               producers=self.config.producers)
            envelope = delivery.validate(message.payload)
            if message.message_id != envelope["attempt_id"]:
                raise ContractError("message_id does not match attempt_id")
        except (InvalidMessage, ContractError) as exc:
            self.delivery_spool.quarantine(entry, f"invalid envelope: {exc}")
            summary["quarantined"] += 1
            return
        attempt = journal.get(envelope["attempt_id"])
        now = utc_now(self.clock)
        if attempt is None:
            journal.begin(envelope, now)     # committed BEFORE the provider is called
            attempt = journal.get(envelope["attempt_id"])
            self._call(journal, attempt, envelope, summary)
        elif attempt["state"] == "calling":
            # An earlier run died during the provider call: never call again.
            journal.record(attempt, "ambiguous", None,
                           "interrupted during provider call; not repeated", now,
                           still_open=False)
            summary["ambiguous_after_crash"] += 1
        self._publish_pending(journal, summary, envelope["attempt_id"])
        self.delivery_spool.archive(message)

    def _call(self, journal, attempt, envelope, summary):
        provider = self.providers.get(envelope["channel"])
        if provider is None:
            journal.record(attempt, "failed", None,
                           f"channel {envelope['channel']} not configured in notify",
                           utc_now(self.clock), still_open=False)
            return
        try:
            result = provider.send(envelope)
            outcome, reference, detail, final = (result.outcome, result.provider_reference,
                                                 result.detail, result.final)
        except (ProviderTimeout, OSError) as exc:
            outcome, reference, detail, final = "ambiguous", None, repr(exc)[:1024], True
        journal.record(attempt, outcome, reference, detail, utc_now(self.clock),
                       still_open=not final and outcome in ("accepted", "delivered"))
        summary["delivered"] += 1

    def _poll(self, journal, summary):
        for attempt in journal.open_attempts():
            provider = self.providers.get(attempt["channel"])
            if provider is None:
                continue
            journal.count_poll(attempt["attempt_id"])
            summary["polled"] += 1
            for result in provider.poll(attempt):
                journal.record(attempt, result.outcome, result.provider_reference, result.detail,
                               utc_now(self.clock), still_open=not result.final)
                attempt = dict(attempt, outcome=result.outcome)
        self._publish_pending(journal, summary)

    def _publish_pending(self, journal, summary, attempt_id=None):
        for row in journal.unpublished(attempt_id):
            payload = receipts.validate(row["payload"])
            manifest = make_manifest(receipts.KIND, PRODUCER, row["message_id"], payload,
                                     payload["occurred_at"])
            self.receipt_spool.publish(manifest, urgent=bool(row["urgent"]))
            journal.published(row["message_id"])
            summary["receipts_published"] += 1
