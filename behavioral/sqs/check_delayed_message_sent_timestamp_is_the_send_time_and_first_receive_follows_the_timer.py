"""delayed-message-sent-timestamp-is-the-send-time-and-first-receive-follows-the-timer."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delayed-message-sent-timestamp-is-the-send-time-and-first-receive-follows-the-timer"
GROUP = "message-system-attributes"
SERVICES = ["sqs"]

_TIMER_S = 15
_SLACK_MS = 5000
_ROUNDING_MS = 1000
_FOUR = ["SenderId", "SentTimestamp", "ApproximateReceiveCount", "ApproximateFirstReceiveTimestamp"]
_NO_QUEUE = "AWS.SimpleQueueService.NonExistentQueue"


def _drop_queue(sqs, url):
    """Delete the queue; an already-missing queue counts as deleted."""
    try:
        sqs.delete_queue(QueueUrl=url)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != _NO_QUEUE:
            raise


def _now_ms() -> int:
    return int(time.time() * 1000)


def _take(sqs, url, body, budget_s):
    """Long-poll for the message carrying ``body``; return (message, ms when the call returned)."""
    deadline = time.monotonic() + budget_s
    while time.monotonic() < deadline:
        got = sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=1, WaitTimeSeconds=20,
            MessageSystemAttributeNames=_FOUR,
        ).get("Messages", [])
        returned_ms = _now_ms()
        for m in got:
            if m["Body"] == body:
                return m, returned_ms
            raise AssertionError(f"the queue held an unexpected body {m['Body']!r}")
    raise AssertionError(f"no message with body {body!r} arrived within {budget_s}s")


# timing:real-time — visibility: 15 s https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-message-timers.html
@tags("axis:happy-path", "cap:c4", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data", "timing:real-time")
def run(ctx) -> None:
    """A message timer holds the message back, yet SentTimestamp stays the send time and the first
    receive lands after the timer; naming the four attributes returns exactly those four.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/APIReference/API_ReceiveMessage.html
    """
    sqs = ctx.client("sqs")
    caller = ctx.client("sts").get_caller_identity()["UserId"]
    name = ctx.unique_name("sim2real-timer-attrs-")
    url = sqs.create_queue(
        QueueName=name, Attributes={"VisibilityTimeout": "60"}, tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(lambda u=url: _drop_queue(sqs, u))

    body = f"timed-{name}"
    before_send = _now_ms()
    sqs.send_message(QueueUrl=url, MessageBody=body, DelaySeconds=_TIMER_S)
    after_send = _now_ms()

    msg, first_returned = _take(sqs, url, body, budget_s=90)
    attrs = msg.get("Attributes", {})
    assert sorted(attrs) == sorted(_FOUR), (
        f"naming {sorted(_FOUR)} returned attribute keys {sorted(attrs)!r}"
    )
    assert attrs["ApproximateReceiveCount"] == "1", (
        f"first receive reported ApproximateReceiveCount {attrs['ApproximateReceiveCount']!r}"
    )
    assert attrs["SenderId"] == caller, (
        f"SenderId has length {len(attrs['SenderId'])}, does not equal the caller's UserId"
    )
    sent = int(attrs["SentTimestamp"])
    first = int(attrs["ApproximateFirstReceiveTimestamp"])
    assert before_send - _SLACK_MS <= sent <= after_send + _SLACK_MS, (
        f"SentTimestamp {sent} is not the send time [{before_send}, {after_send}] "
        f"within {_SLACK_MS} ms; a {_TIMER_S}s timer must not move it"
    )
    # Both are server timestamps; only millisecond rounding separates them from the timer.
    assert first - sent >= (_TIMER_S * 1000) - _ROUNDING_MS, (
        f"first receive {first} came {first - sent} ms after SentTimestamp {sent}, "
        f"inside the {_TIMER_S}s timer"
    )
    assert first <= first_returned + _SLACK_MS, (
        f"ApproximateFirstReceiveTimestamp {first} is after the receive returned at {first_returned}"
    )

    sqs.change_message_visibility(
        QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"], VisibilityTimeout=0
    )
    again, _ = _take(sqs, url, body, budget_s=60)
    redo = again.get("Attributes", {})
    assert sorted(redo) == sorted(_FOUR), f"second receive returned keys {sorted(redo)!r}"
    assert redo["ApproximateReceiveCount"] == "2", (
        f"second receive reported ApproximateReceiveCount {redo['ApproximateReceiveCount']!r}"
    )
    assert int(redo["ApproximateFirstReceiveTimestamp"]) == first, (
        f"ApproximateFirstReceiveTimestamp moved from {first} to "
        f"{redo['ApproximateFirstReceiveTimestamp']} on redelivery"
    )
    assert int(redo["SentTimestamp"]) == sent, (
        f"SentTimestamp moved from {sent} to {redo['SentTimestamp']} on redelivery"
    )
    assert again["MessageId"] == msg["MessageId"], "the redelivered message has a different MessageId"
    sqs.delete_message(QueueUrl=url, ReceiptHandle=again["ReceiptHandle"])


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
