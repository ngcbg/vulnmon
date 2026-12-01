"""Delivery providers. Step 5 ships only FakeProvider; real paging providers
come with architecture stage 3."""
from dataclasses import dataclass
import json
import os


class ProviderTimeout(Exception):
    """The call may or may not have reached the provider: the outcome is ambiguous."""


@dataclass(frozen=True)
class Result:
    outcome: str                   # accepted | delivered | failed | acknowledged
    provider_reference: str | None
    detail: str | None = None
    final: bool = False            # True: no later outcomes (poll) expected


class FakeProvider:
    """Scripted provider for tests and the offline pipeline.

    Fixture (JSON), all keys optional::

        {"send": ["failed", "delivered"],   # per attempt number; the last repeats
         "ack_after_polls": 1}              # null: never acknowledged

    ``send`` values: accepted, delivered, failed, timeout (-> ambiguous).
    Default: delivered, never acknowledged.
    """
    def __init__(self, channel):
        self.channel = channel
        script = {}
        if channel.fixture is not None:
            script = json.loads(channel.fixture.read_text())
        self.send_script = script.get("send", ["delivered"])
        self.ack_after_polls = script.get("ack_after_polls")

    def _log(self, line):
        if self.channel.calls_log is not None:
            fd = os.open(self.channel.calls_log, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            try:
                os.write(fd, (line + "\n").encode())
                os.fsync(fd)
            finally:
                os.close(fd)

    def send(self, envelope):
        """Idempotency key: envelope['event_id'] (a real provider would dedupe on it)."""
        self._log(f"send {envelope['attempt_id']}")
        index = min(envelope["attempt_no"], len(self.send_script)) - 1
        behaviour = self.send_script[index]
        if behaviour == "timeout":
            raise ProviderTimeout("fake provider timeout")
        reference = f"fake-{envelope['event_id']}-{envelope['attempt_no']}"
        if behaviour == "failed":
            return Result("failed", reference, "fake provider rejected the message", final=True)
        return Result(behaviour, reference,
                      final=self.ack_after_polls is None and behaviour == "delivered")

    def poll(self, attempt):
        """Later outcomes for an open attempt: [] or [Result]."""
        self._log(f"poll {attempt['attempt_id']}")
        if self.ack_after_polls is not None and attempt["polls"] + 1 >= self.ack_after_polls:
            return [Result("acknowledged", attempt["provider_reference"], final=True)]
        if attempt["outcome"] == "accepted":
            return [Result("delivered", attempt["provider_reference"],
                           final=self.ack_after_polls is None)]
        return []


def provider_for(channel):
    if channel.provider == "fake":
        return FakeProvider(channel)
    raise ValueError(f"unsupported provider {channel.provider}")
