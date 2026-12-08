"""long-poll-dequeues-every-message-one-per-call-until-all-are-in-flight."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "long-poll-dequeues-every-message-one-per-call-until-all-are-in-flight"
GROUP = "receive"
SERVICES = ["sqs"]

_BODIES = ("north", "south", "east", "west")
_NOT_FOUND = "AWS.SimpleQueueService.NonExistentQueue"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _counts(sqs, url):
    """(visible, in flight) as the queue's approximate counters report them."""
    attrs = sqs.get_queue_attributes(
        QueueUrl=url,
        AttributeNames=["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"],
    )["Attributes"]
    return attrs["ApproximateNumberOfMessages"], attrs["ApproximateNumberOfMessagesNotVisible"]


def _poll_counts(sqs, url, want, *, budget_s: float = 60.0):
    """Read the counters until they equal ``want``; raise quoting the last read otherwise."""
    deadline = time.monotonic() + budget_s
    while True:
        got = _counts(sqs, url)
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"queue counters (visible, in flight) stayed {got!r}, expected {want!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Long polling queries every server: each single-message long poll returns one more queued
    message, never a false empty answer, and it answers empty only once every message is in flight.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-short-and-long-polling.html
    """
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-sqs-lpdrain-")
    url = sqs.create_queue(QueueName=name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), _NOT_FOUND))

    sent = {}
    for body in _BODIES:
        sent[sqs.send_message(QueueUrl=url, MessageBody=body)["MessageId"]] = body
    _poll_counts(sqs, url, (str(len(_BODIES)), "0"))

    received = {}
    for call in range(1, len(_BODIES) + 1):
        # The maximum wait: the guide warns that a short wait can still answer empty.
        messages = sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=1, WaitTimeSeconds=20, VisibilityTimeout=600
        ).get("Messages", [])
        assert len(messages) == 1, (
            f"long poll {call} of {len(_BODIES)} returned {len(messages)} messages with "
            f"{len(_BODIES) - len(received)} still queued: {messages!r}"
        )
        message = messages[0]
        assert message["MessageId"] not in received, (
            f"long poll {call} returned an already-received message again: {message['Body']!r}"
        )
        received[message["MessageId"]] = message["Body"]

    assert received == sent, (
        f"the long polls returned {sorted(received.values())!r}, expected every sent body "
        f"{sorted(sent.values())!r} under its own MessageId"
    )

    # Every message is now in flight, so a long poll has nothing to return before its wait expires.
    leftover = sqs.receive_message(
        QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=3
    ).get("Messages", [])
    assert leftover == [], (
        f"a long poll with every message in flight returned {[m['Body'] for m in leftover]!r}"
    )
    _poll_counts(sqs, url, ("0", str(len(_BODIES))))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
