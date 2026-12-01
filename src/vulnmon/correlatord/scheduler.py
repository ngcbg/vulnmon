"""Priority-aware bounded scheduler: ``vulnmon-core run`` (design note §6).

Before every step the scheduler re-reads all pending work and chooses a class:

1. a lower class whose wait since it was last served exceeds its max wait;
2. otherwise urgent, unless ``urgent_ratio`` urgent steps ran in a row while
   lower work waited;
3. normal before bulk under the same rule with ``normal_ratio``.

Each step is one lock unit or one read/evaluate/commit cycle. A step that has
started is never interrupted; the budget is checked between steps.
"""
from collections import Counter
from dataclasses import dataclass, field
import time

from vulnmon.common.spool import claim_base
from .config import INTELLIGENCE, INVENTORY, RECEIPTS
from .persistence.sqlite import CLASSES, LockTimeout, parse_iso

TRANSIENT_LIMIT = 3
REPORT_CHECK_SECONDS = 5.0   # how often a run re-checks whether a report is due


@dataclass
class Fairness:
    urgent_streak: int = 0
    normal_streak: int = 0
    last_served: dict = field(default_factory=dict)   # class -> clock time


def choose(waits, state, cfg):
    """Pick a class from {class: waited seconds or None}; pure, for testing."""
    available = {c: w for c, w in waits.items() if w is not None}
    if not available:
        return None
    overdue = [(available[c] / limit, c) for c, limit in
               (("normal", cfg.max_wait_normal), ("bulk", cfg.max_wait_bulk))
               if c in available and available[c] > limit]
    if overdue:
        return max(overdue)[1]
    lower = "normal" in available or "bulk" in available
    if "urgent" in available and (not lower or state.urgent_streak < cfg.urgent_ratio):
        return "urgent"
    if "normal" in available and ("bulk" not in available
                                  or state.normal_streak < cfg.normal_ratio):
        return "normal"
    return "bulk"


def record(state, chosen, waits, now):
    lower_waiting = waits.get("normal") is not None or waits.get("bulk") is not None
    state.urgent_streak = state.urgent_streak + 1 if chosen == "urgent" and lower_waiting else 0
    if chosen == "normal":
        state.normal_streak += 1 if waits.get("bulk") is not None else 0
    elif chosen == "bulk":
        state.normal_streak = 0
    state.last_served[chosen] = now


class Runner:
    def __init__(self, core, intake, config, *, clock=time.time, monotonic=time.monotonic):
        self.core = core
        self.store = core.store
        self.intake = intake
        self.config = config
        self.clock = clock
        self.monotonic = monotonic
        self.state = Fairness()
        self.failures = Counter()
        self._report = (None, None)   # (checked at monotonic, (due, age))
        self.reports_disabled = False
        self.trace = []   # (class, action kind) per executed step, for tests and debugging

    def candidates(self):
        """{class: (age seconds, action)}; within a class: jobs/intake by design order."""
        now = self.clock()
        jobs = self.store.pending_jobs()
        found = {}

        def job(cls):
            info = jobs.get(cls)
            if info is None:
                return None
            return now - parse_iso(info["created_at"]), ("job", info["job"])

        def entry(spool):
            item = self.intake.oldest(spool)
            if item is None:
                return None
            return now - item.mtime_ns / 1e9, ("intake", spool, item)

        deliveries = self.store.pending_deliveries(now) if self.config.delivery else {}

        def export(cls):
            info = deliveries.get(cls)
            if info is None:
                return None
            return max(0.0, now - parse_iso(info["due_at"])), ("export", info["delivery"])

        # Urgent order (step 5 §9): receipts, exports, urgent jobs, intelligence intake.
        # The class age is the oldest of them.
        urgent = [c for c in (entry(RECEIPTS), export("urgent"), job("urgent"),
                              entry(INTELLIGENCE)) if c is not None]
        if urgent:
            found["urgent"] = (max(age for age, _ in urgent), urgent[0][1])
        normal = [c for c in (export("normal"), job("normal")) if c is not None]
        if normal:
            found["normal"] = (max(age for age, _ in normal), normal[0][1])
        bulk = [c for c in (entry(INVENTORY), job("bulk"), self.report_candidate())
                if c is not None]
        if bulk:
            found["bulk"] = max(bulk, key=lambda c: c[0])  # oldest first
        return found, now

    def report_candidate(self):
        if self.config.reports is None or self.reports_disabled:
            return None
        checked, result = self._report
        if checked is None or self.monotonic() - checked >= REPORT_CHECK_SECONDS:
            result = self.store.report_due(self.config.reports)
            self._report = (self.monotonic(), result)
        due, age = result
        return (age, ("report",)) if due else None

    def waits(self, found, now):
        """Wait = time since the oldest item arrived or the class was last served."""
        result = {}
        for cls in CLASSES:
            if cls in found:
                age = found[cls][0]
                served = self.state.last_served.get(cls)
                result[cls] = age if served is None else min(age, now - served)
            else:
                result[cls] = None
        return result

    def execute(self, action, summary):
        if action[0] == "export":
            try:
                step = self.core.export_step(action[1])
            except LockTimeout:
                raise
            except Exception as exc:  # e.g. an envelope that fails its contract
                summary["errors"].append(f"export delivery {action[1]}: {exc!r}")
                self.store.export_failed(action[1], repr(exc))
                return
            for key in ("exported", "export_failed"):
                summary[key] += step.get(key, 0)
            return
        if action[0] == "report":
            try:
                result = self.core.report_step()
            except LockTimeout:
                raise
            except Exception as exc:  # report I/O must never stop urgent work
                self.reports_disabled = True
                summary["errors"].append(f"report: {exc!r}")
                self.store.alert("report", "reports", f"report export failed: {exc!r}")
                return
            self._report = (None, None)
            summary["reports"].append(result["name"])
            return
        if action[0] == "job":
            job_id = action[1]
            try:
                step = self.core.correlate_step(job_id, self.config.scheduler.batch_size)
            except LockTimeout:
                raise
            except Exception as exc:  # evaluation failure; counted, retried, then failed
                status = self.store.job_failed(job_id, repr(exc))
                summary["errors"].append(f"job {job_id}: {exc!r} ({status})")
                return
            for key in ("evaluated", "written", "stale_items", "stale_batches"):
                summary[key] += step.get(key, 0)
            seconds = step.get("evaluation_seconds", 0.0)
            summary["evaluation_seconds_total"] += seconds
            summary["evaluation_seconds_max"] = max(summary["evaluation_seconds_max"], seconds)
            summary["truncated_batches"] += int(step.get("truncated", False))
            return
        _, spool, entry = action
        try:
            if spool == INTELLIGENCE:
                outcome = self.intake.step_intelligence(entry)
            elif spool == RECEIPTS:
                outcome = self.intake.step_receipt(entry)
            else:
                outcome = self.intake.step_inventory(entry)
        except LockTimeout:
            raise
        except Exception as exc:  # transient: entry stays in new/
            key = (spool, claim_base(entry.name))   # stable across privatization
            self.failures[key] += 1
            summary["errors"].append(f"{spool}/{entry.name}: {exc!r}")
            if self.failures[key] >= TRANSIENT_LIMIT:
                self.intake.skip.add(key)
                try:
                    self.store.alert("intake", f"{spool}/{entry.name}",
                                     f"skipped after {TRANSIENT_LIMIT} transient failures: {exc!r}")
                except LockTimeout:
                    raise
            return
        summary["intake"][f"{spool}:{outcome['outcome']}"] += 1

    def run(self, budget_seconds=None, max_steps=None):
        budget = self.config.scheduler.budget_seconds if budget_seconds is None else budget_seconds
        deadline = self.monotonic() + budget
        summary = {"steps": Counter(), "evaluated": 0, "written": 0, "stale_items": 0,
                   "stale_batches": 0, "intake": Counter(), "errors": [],
                   "exported": 0, "export_failed": 0, "reports": [],
                   "evaluation_seconds_total": 0.0, "evaluation_seconds_max": 0.0,
                   "truncated_batches": 0,
                   "config_sha256": self.config.sha256}
        stop = "idle"
        steps = 0
        try:
            # Receipt timeouts and overdue acknowledgements: one cheap unit per run.
            summary["delivery_sweep"] = self.core.delivery_sweep()
            while True:
                if max_steps is not None and steps >= max_steps:
                    stop = "max_steps"
                    break
                if self.monotonic() >= deadline:
                    stop = "budget"
                    break
                found, now = self.candidates()
                waits = self.waits(found, now)
                cls = choose(waits, self.state, self.config.scheduler)
                if cls is None:
                    break
                self.trace.append((cls, found[cls][1][0]))
                self.execute(found[cls][1], summary)
                record(self.state, cls, waits, now)
                summary["steps"][cls] += 1
                steps += 1
        except LockTimeout:
            stop = "lock_busy"
        summary["stop"] = stop
        try:
            found, now = self.candidates()
            summary["backlog"] = {cls: {"oldest_age_seconds": round(found[cls][0], 3)}
                                  for cls in found}
            summary["pending_jobs"] = self.store.pending_jobs()
        except LockTimeout:
            summary["backlog"] = None
        summary["steps"] = dict(summary["steps"])
        summary["intake"] = dict(summary["intake"])
        return summary
