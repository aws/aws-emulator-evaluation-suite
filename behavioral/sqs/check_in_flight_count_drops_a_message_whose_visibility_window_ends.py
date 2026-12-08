"""in-flight-count-drops-a-message-whose-visibility-window-ends."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "in-flight-count-drops-a-message-whose-visibility-window-ends"
GROUP = "visibility"
SERVICES = ["sqs"]

_HELD = "held-for-ten-minutes"
_BRIEF = "held-for-five-seconds"


def _drop_queue(sqs, url: str):
    def run_undo() -> None:
        try:
            sqs.delete_queue(QueueUrl=url)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AWS.SimpleQueueService.NonExistentQueue":
                raise

    return run_undo


def _until(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return time.monotonic() + (cap_s if left is None else max(5.0, min(cap_s, left - 15.0)))


def _settle(ctx, sqs, url: str, want: tuple[int, int], when: str) -> None:
    """Poll (visible, in flight) until it reads ``want``; raise naming the last read."""
    deadline = _until(ctx, 90)
    while True:
        attrs = sqs.get_queue_attributes(
            QueueUrl=url,
            AttributeNames=["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"],
        )["Attributes"]
        got = (
            int(attrs["ApproximateNumberOfMessages"]),
            int(attrs["ApproximateNumberOfMessagesNotVisible"]),
        )
        if got == want:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"{when}: (visible, in flight) stayed {got!r}, expected {want!r}")
        time.sleep(2)


def _receive_one(ctx, sqs, url: str, visibility_s: int) -> dict:
    """The next message received with ``visibility_s``; raises if none arrives in time."""
    deadline = _until(ctx, 60)
    while True:
        msgs = sqs.receive_message(
            QueueUrl=url,
            MaxNumberOfMessages=1,
            WaitTimeSeconds=5,
            VisibilityTimeout=visibility_s,
            MessageSystemAttributeNames=["ApproximateReceiveCount"],
        ).get("Messages", [])
        if msgs:
            return msgs[0]
        if time.monotonic() > deadline:
            raise AssertionError(f"no message was received with VisibilityTimeout={visibility_s}")


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A received, undeleted message counts in ApproximateNumberOfMessagesNotVisible only until its
    visibility window ends: then it counts as visible and is redelivered, while a sibling with a
    longer window stays counted in flight, and deleting both empties both counters.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-visibility-timeout.html
    """
    sqs = ctx.client("sqs")
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-inflight-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(_drop_queue(sqs, url))

    sqs.send_message(QueueUrl=url, MessageBody=_HELD)
    held = _receive_one(ctx, sqs, url, 600)
    assert held["Body"] == _HELD, f"first receive returned {held['Body']!r}, expected {_HELD!r}"
    _settle(ctx, sqs, url, (0, 1), "with one message received and not deleted")

    sqs.send_message(QueueUrl=url, MessageBody=_BRIEF)
    brief = _receive_one(ctx, sqs, url, 5)
    assert brief["Body"] == _BRIEF, f"second receive returned {brief['Body']!r}, expected {_BRIEF!r}"

    # The brief message's window lapses with no call on it; only its count moves.
    _settle(ctx, sqs, url, (1, 1), "after the five-second window ended")

    again = _receive_one(ctx, sqs, url, 600)
    assert again["Body"] == _BRIEF, (
        f"redelivery returned {again['Body']!r}; only {_BRIEF!r} left its window"
    )
    count = again.get("Attributes", {}).get("ApproximateReceiveCount")
    assert count == "2", f"the redelivered message reported ApproximateReceiveCount {count!r}"
    _settle(ctx, sqs, url, (0, 2), "with both messages back in flight")

    for msg in (held, again):
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    _settle(ctx, sqs, url, (0, 0), "after deleting both in-flight messages")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
