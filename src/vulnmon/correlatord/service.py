"""Application facade: work classification and bounded correlation steps."""
from . import policy
from .config import CoreConfig
from .matchers import reconcile
from .persistence.interface import Persistence, StaleBatch


class Core:
    def __init__(self, store: Persistence, config: CoreConfig | None = None):
        self.store = store
        self.config = config or CoreConfig()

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
        """One read -> evaluate (no lock held) -> revision-checked commit cycle."""
        if not 1 <= batch_size <= 500:
            raise ValueError("batch size outside supported limits")
        batch = self.store.next_job_batch(job_id, batch_size)
        if batch is None:
            return {"evaluated": 0, "written": 0, "stale_items": 0, "stale_batches": 0,
                    "done": True}
        token, candidates = batch
        for item in candidates:
            match = reconcile(item["component"], item["advisories"])
            item.update(applicability=match.applicability.value, reason=match.reason,
                        priority=policy.priority(item["component"], match, item["advisories"]),
                        policy_version=policy.VERSION)
        try:
            result = self.store.commit_job_batch(token, candidates)
        except StaleBatch:
            return {"evaluated": len(candidates), "written": 0, "stale_items": 0,
                    "stale_batches": 1, "done": False}
        return {"evaluated": len(candidates), "stale_batches": 0, **result}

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
