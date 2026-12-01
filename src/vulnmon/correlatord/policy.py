"""Illustrative policy only, not the organization's approved P0-P3 rules.

Only evidence from a configured source (``[sources]``) can raise P0; which
source and trust level that was is recorded with the decision (step 6 §9).
"""
from .matchers import Applicability

VERSION = "fixture-policy-v2"


def priority(component, match, advisories, sources):
    if match.applicability not in (Applicability.AFFECTED, Applicability.UNKNOWN):
        return None
    if any(a["source"] in sources and (
        a["known_exploited"] is True or (
            component["exposure"] == "edge" and a["impact"] == "remote_code_execution"
            and a["authentication_required"] is False
        )
    ) for a in advisories):
        return "P0"
    if match.applicability == Applicability.AFFECTED:
        return "P1"
    return None
