"""long-poll-over-only-hidden-messages-waits-out-its-wait-time."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "long-poll-over-only-hidden-messages-waits-out-its-wait-time"
GROUP = "polling"
SERVICES = ["sqs"]

_WAIT_S = 10
_MISSING = "AWS.SimpleQueueService.NonExistentQueue"


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _remaining(ctx, cap_s: float) -> float:
    """Seconds a wait may take: ``cap_s``, or less when the runner has less time left."""
    left = ctx.time_left()
    return max(1.0, min(cap_s, cap_s if left is None else left - 5.0))


def _counters(ctx, sqs, url, want: dict) -> dict:
    """Poll the queue's approximate counters until they equal ``want``; return the last read."""
    counts: dict = {}
    deadline = time.monotonic() + _remaining(ctx, 60)
    while time.monotonic() < deadline:
        counts = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=sorted(want))["Attributes"]
        if counts == want:
            break
        time.sleep(2)
    return counts


# timing:real-time — lease: 10 s https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-short-and-long-polling.html
@tags("axis:happy-path", "cap:c4", "concern:data-plane", "dp:api", "plane:data", "timing:real-time")
def run(ctx) -> None:
    """A long poll of a queue whose only messages are in flight or delayed answers empty only once
    its wait time expires, and a message that is visible is returned without the hidden ones.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-short-and-long-polling.html
    """
    sqs = ctx.client("sqs")
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-behav-lphid-"),
        Attributes={"ReceiveMessageWaitTimeSeconds": "0"},
        tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), _MISSING))

    sqs.send_message(QueueUrl=url, MessageBody="held-in-flight")
    taken: list = []
    deadline = time.monotonic() + _remaining(ctx, 30)
    while not taken and time.monotonic() < deadline:
        taken = sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=1, WaitTimeSeconds=2, VisibilityTimeout=600
        ).get("Messages", [])
    assert [m["Body"] for m in taken] == ["held-in-flight"], (
        f"the first message was never received; got {[m['Body'] for m in taken]!r}"
    )
    sqs.send_message(QueueUrl=url, MessageBody="held-by-delay", DelaySeconds=600)

    hidden = {
        "ApproximateNumberOfMessages": "0",
        "ApproximateNumberOfMessagesDelayed": "1",
        "ApproximateNumberOfMessagesNotVisible": "1",
    }
    counts = _counters(ctx, sqs, url, hidden)
    assert counts == hidden, f"queue counters were {counts!r}, expected {hidden!r}"

    started = time.monotonic()
    empty = sqs.receive_message(
        QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=_WAIT_S
    ).get("Messages", [])
    elapsed = time.monotonic() - started
    assert not empty, (
        f"a long poll over only hidden messages returned {[m['Body'] for m in empty]!r}"
    )
    # The caller's clock spans the whole server-side wait, so 1 s covers clock granularity only.
    assert elapsed >= _WAIT_S - 1, (
        f"the empty long poll answered after {elapsed:.1f}s; an empty answer comes only once the "
        f"{_WAIT_S}s wait time expires"
    )

    sqs.send_message(QueueUrl=url, MessageBody="visible")
    got: list = []
    deadline = time.monotonic() + _remaining(ctx, 40)
    while not got and time.monotonic() < deadline:
        got = sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=_WAIT_S
        ).get("Messages", [])
    assert [m["Body"] for m in got] == ["visible"], (
        f"the long poll returned {[m['Body'] for m in got]!r}; expected only the visible message"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
