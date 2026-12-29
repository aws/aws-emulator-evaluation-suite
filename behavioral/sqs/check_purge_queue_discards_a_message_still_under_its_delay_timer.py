"""purge-queue-discards-a-message-still-under-its-delay-timer."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "purge-queue-discards-a-message-still-under-its-delay-timer"
GROUP = "purge"
SERVICES = ["sqs"]

_GONE = "AWS.SimpleQueueService.NonExistentQueue"
_DELAY_S = 90
_MSG_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_COUNTERS = (
    "ApproximateNumberOfMessages",
    "ApproximateNumberOfMessagesNotVisible",
    "ApproximateNumberOfMessagesDelayed",
)


def _teardown(undo, *not_found: str):
    """A cleanup that raises unless the delete succeeds or answers one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _left(ctx, cap: float) -> float:
    """Seconds a wait may take: ``cap``, held under the check's remaining budget."""
    left = ctx.time_left()
    return cap if left is None else max(5.0, min(cap, left - 30.0))


def _counters(sqs, url) -> dict:
    attrs = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=list(_COUNTERS))["Attributes"]
    return {k: attrs.get(k) for k in _COUNTERS}


def _poll_counters(ctx, sqs, url, want: dict, what: str) -> None:
    """Poll the three message counters until they read ``want``; raise on timeout."""
    deadline = time.monotonic() + _left(ctx, 90.0)
    while True:
        got = _counters(sqs, url)
        if got == want:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: counters stayed {got!r}, expected {want!r}")
        time.sleep(2)


def _receive_one(ctx, sqs, url, budget_s: float) -> dict:
    """Long-poll until one message arrives; raise when ``budget_s`` runs out first."""
    deadline = time.monotonic() + _left(ctx, budget_s)
    while True:
        got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=1, WaitTimeSeconds=20).get(
            "Messages", []
        )
        if got:
            return got[0]
        if time.monotonic() > deadline:
            raise AssertionError(f"no message arrived within {budget_s:.0f}s")


# timing:real-time — visibility: 90 s https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-message-timers.html
@tags("axis:negative-delivery", "cap:c4", "concern:data-plane", "dp:api", "plane:data", "timing:real-time")
def run(ctx) -> None:
    """PurgeQueue removes a message still hidden by its per-message delay: once the timer would
    have ended it is never delivered, while the same message on an unpurged twin queue arrives.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/APIReference/API_PurgeQueue.html
    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-message-timers.html
    """
    sqs = ctx.client("sqs")
    purged_name = ctx.unique_name("sim2real-purgedelay-")
    twin_name = ctx.unique_name("sim2real-delaytwin-")

    purged = sqs.create_queue(QueueName=purged_name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=purged: sqs.delete_queue(QueueUrl=u), _GONE))
    twin = sqs.create_queue(QueueName=twin_name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=twin: sqs.delete_queue(QueueUrl=u), _GONE))
    assert purged.endswith(f"/{ctx.account}/{purged_name}"), "the purged queue URL does not end with the account and the queue name sent"
    assert twin.endswith(f"/{ctx.account}/{twin_name}"), "the twin queue URL does not end with the account and the queue name sent"

    body = "held by its own delay timer"
    # The purged queue's copy is sent first, so its timer ends before the twin's.
    sent_purged = sqs.send_message(QueueUrl=purged, MessageBody=body, DelaySeconds=_DELAY_S)
    sent_twin = sqs.send_message(QueueUrl=twin, MessageBody=body, DelaySeconds=_DELAY_S)
    for sent in (sent_purged, sent_twin):
        assert _MSG_ID.fullmatch(sent["MessageId"]), f"MessageId {sent['MessageId']!r} is no UUID"

    delayed = {
        "ApproximateNumberOfMessages": "0",
        "ApproximateNumberOfMessagesNotVisible": "0",
        "ApproximateNumberOfMessagesDelayed": "1",
    }
    _poll_counters(ctx, sqs, purged, delayed, "before the purge, the delayed message")

    sqs.purge_queue(QueueUrl=purged)

    arrived = _receive_one(ctx, sqs, twin, _DELAY_S + 90.0)
    assert arrived["Body"] == body, f"the twin queue delivered body {arrived['Body']!r}"
    assert arrived["MessageId"] == sent_twin["MessageId"], (
        "the twin queue delivered a message other than the one sent to it"
    )

    # The purged copy's timer ended before the twin's copy arrived.
    late = sqs.receive_message(QueueUrl=purged, MaxNumberOfMessages=10, WaitTimeSeconds=10).get(
        "Messages", []
    )
    assert late == [], (
        f"the purged queue delivered {[m['Body'] for m in late]!r} after its delay timer ended"
    )
    empty = dict.fromkeys(_COUNTERS, "0")
    _poll_counters(ctx, sqs, purged, empty, "after the purge, the purged queue")

    fresh = "sent once the purge had finished"
    sent_fresh = sqs.send_message(QueueUrl=purged, MessageBody=fresh)
    after = _receive_one(ctx, sqs, purged, 60.0)
    assert (after["Body"], after["MessageId"]) == (fresh, sent_fresh["MessageId"]), (
        f"the purged queue delivered {after['Body']!r} instead of the message sent after the purge"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
