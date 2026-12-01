"""Delivery request payload (kind ``delivery.request``), core -> notify.

Minimum necessary content for a responder (step 5 design note §5.1, owner
decision Q3): identities, priority, the affected package with installed and
known fixed versions, and a summary the core renders from a fixed template.
No scopes, producers, evidence or advisory prose. The notify identity holds
provider credentials and talks to the outside, so it gets nothing more.
"""
import re

from vulnmon.common.contracts import ContractError, fields, string, timestamp

KIND = "delivery.request"
PRODUCER = "core"
CLASSES = ("urgent", "normal")
PRIORITIES = ("P0", "P1")
APPLICABILITY = ("unknown", "affected", "not_affected", "fixed")
MAX_SUMMARY = 512
MAX_FIXED_VERSIONS = 16
ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
SUBJECT = ("vulnerability_id", "asset_id", "package", "installed_version", "fixed_versions",
           "applicability")


def _text(value, name, limit=512):
    """Printable single-line text: values originate from inventory and advisories."""
    string(value, name)
    if len(value) > limit or not value.isprintable():
        raise ContractError(f"invalid {name}")


def event_id(instance_id, outbox_id):
    return f"{instance_id}.evt{outbox_id}"


def attempt_id(event, channel, attempt_no):
    return f"{event}.{channel}.{attempt_no}"


def summary(subject, priority):
    """Fixed template; inputs are bounded printable strings."""
    fixed = ", ".join(subject["fixed_versions"]) or "no known fixed version"
    text = (f"{priority} {subject['vulnerability_id']}: {subject['package']} "
            f"{subject['installed_version']} on {subject['asset_id']} is "
            f"{subject['applicability']}; fixed in {fixed}")
    return text if len(text) <= MAX_SUMMARY else text[:MAX_SUMMARY - 3] + "..."


def validate(payload):
    fields(payload, ("event_id", "attempt_id", "attempt_no", "channel", "class", "priority",
                     "deliver_by", "subject", "summary", "report_ref"))
    for key in ("event_id", "attempt_id"):
        if not isinstance(payload[key], str) or not ID.fullmatch(payload[key]):
            raise ContractError(f"invalid {key}")
    if type(payload["attempt_no"]) is not int or not 1 <= payload["attempt_no"] <= 1000:
        raise ContractError("invalid attempt_no")
    if not isinstance(payload["channel"], str) or not re.fullmatch(r"[a-z][a-z0-9_-]{0,31}",
                                                                   payload["channel"]):
        raise ContractError("invalid channel")
    if payload["attempt_id"] != attempt_id(payload["event_id"], payload["channel"],
                                           payload["attempt_no"]):
        raise ContractError("attempt_id does not match event, channel and attempt number")
    if payload["class"] not in CLASSES or payload["priority"] not in PRIORITIES:
        raise ContractError("invalid class or priority")
    timestamp(payload["deliver_by"])
    subject = payload["subject"]
    fields(subject, SUBJECT)
    for key in ("vulnerability_id", "asset_id", "package", "installed_version"):
        _text(subject[key], key)
    versions = subject["fixed_versions"]
    if not isinstance(versions, list) or len(versions) > MAX_FIXED_VERSIONS:
        raise ContractError("invalid fixed_versions")
    for version in versions:
        _text(version, "fixed_versions[]")
    if subject["applicability"] not in APPLICABILITY:
        raise ContractError("invalid applicability")
    _text(payload["summary"], "summary", MAX_SUMMARY)
    if type(payload["report_ref"]) is not int or payload["report_ref"] < 1:
        raise ContractError("invalid report_ref")
    return payload
