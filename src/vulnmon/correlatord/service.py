"""Application facade: work classification and bounded core steps."""
import time

from vulnmon.common.contracts import loads
from vulnmon.common.spool import Spool, SpoolError
from . import policy, report
from .config import CoreConfig
from .matchers import reconcile
from .persistence.interface import Persistence, StaleBatch


class Core:
    def __init__(self, store: Persistence, config: CoreConfig | None = None, *,
                 delivery_spool=None, monotonic=time.monotonic):
        self.store = store
        self.monotonic = monotonic
        self.config = config or CoreConfig()
        self.delivery_spool = delivery_spool
        if delivery_spool is None and self.config.delivery is not None:
            self.delivery_spool = Spool(self.config.delivery.path)

    # -- trusted classification (design note §6.1) --------------------------

    def classify_advisory(self, advisory):
        if (advisory["source"] in self.config.urgent_sources
                or (advisory["ecosystem"], advisory["package"]) in self.config.crown_jewels):
            return "urgent"
        return "normal"

    def classify_generation(self, snapshot):
        # Owner decision 2026-11-30: generation jobs stay normal, even with crown jewels.
        return "normal"

    # -- correlation -------------------------------------------------------

    def correlate_step(self, job_id, batch_size=100):
        """One read -> evaluate (no lock held) -> revision-checked commit cycle.

        Evaluation stops after ``evaluation_budget_seconds`` (review R-14): the
        evaluated prefix is committed, the cursor stops after its last item and
        a truncated batch never completes the job. At least one item is always
        evaluated, so every step makes progress.
        """
        if not 1 <= batch_size <= 500:
            raise ValueError("batch size outside supported limits")
        batch = self.store.next_job_batch(job_id, batch_size)
        if batch is None:
            return {"evaluated": 0, "written": 0, "stale_items": 0, "stale_batches": 0,
                    "done": True, "evaluation_seconds": 0.0, "truncated": False}
        token, candidates = batch
        sources = self.config.sources
        budget = self.config.scheduler.evaluation_budget_seconds
        started = self.monotonic()
        evaluated = []
        for item in candidates:
            if evaluated and self.monotonic() - started >= budget:
                break
            match = reconcile(item["component"], item["advisories"], sources)
            trust = {a["source"]: sources[a["source"]].trust
                     for a in item["advisories"] if a["source"] in sources}
            item.update(applicability=match.applicability.value, reason=match.reason,
                        priority=policy.priority(item["component"], match, item["advisories"],
                                                 sources),
                        policy_version=policy.VERSION,
                        evidence={"revisions": item["evidence_ids"],
                                  "comparator": match.comparator, "trust": trust})
            evaluated.append(item)
        elapsed = self.monotonic() - started
        truncated = len(evaluated) < len(candidates)
        if truncated:
            token = (*token[:3], False)   # a truncated batch is never the last one
        try:
            routing = self.config.delivery.route if self.config.delivery else None
            result = self.store.commit_job_batch(token, evaluated, routing)
        except StaleBatch:
            return {"evaluated": len(evaluated), "written": 0, "stale_items": 0,
                    "stale_batches": 1, "done": False, "evaluation_seconds": elapsed,
                    "truncated": truncated}
        return {"evaluated": len(evaluated), "stale_batches": 0, **result,
                "evaluation_seconds": elapsed, "truncated": truncated}

    def drain_job(self, job_id, batch_size=100, max_batches=1000):
        """Test/dev helper: run one job to completion."""
        total = {"evaluated": 0, "written": 0, "stale_items": 0, "stale_batches": 0}
        for _ in range(max_batches):
            step = self.correlate_step(job_id, batch_size)
            for key in total:
                total[key] += step.get(key, 0)
            if step["done"]:
                break
        return total

    # -- delivery export (step 5 design note §5) ---------------------------

    def export_step(self, delivery_id):
        """Unit A (attempt + stored envelope) -> publish without lock -> unit B."""
        attempt = self.store.begin_export(delivery_id)
        if attempt is None:
            return {"exported": 0}
        manifest = loads(attempt["manifest"].encode())
        try:
            published = self.delivery_spool.publish(manifest, urgent=attempt["class"] == "urgent")
        except (OSError, SpoolError) as exc:   # spool full, disk full: nothing was sent
            self.store.export_failed(delivery_id, repr(exc))
            return {"exported": 0, "export_failed": 1}
        self.store.export_published(attempt["attempt_id"])
        return {"exported": 1, "recovered": int(attempt["recovered"]),
                "duplicate": int(published.duplicate)}

    def delivery_sweep(self):
        if self.config.delivery is None:
            return {}
        return self.store.delivery_sweep(self.config.delivery)

    # -- report snapshots (§8) ---------------------------------------------

    def report_step(self):
        return report.export(self.store, self.config.reports)
