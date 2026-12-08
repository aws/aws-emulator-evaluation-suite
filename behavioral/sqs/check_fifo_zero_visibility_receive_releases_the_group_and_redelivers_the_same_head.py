"""fifo-zero-visibility-receive-releases-the-group-and-redelivers-the-same-head."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fifo-zero-visibility-receive-releases-the-group-and-redelivers-the-same-head"
GROUP = "fifo-ordering"
SERVICES = ["sqs"]


def _gone_ok(undo, *not_found: str):
    """Wrap a delete so that only the queue's own not-found codes are swallowed."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return _run


def _next(sqs, url: str, budget_s: float, **extra) -> dict:
    """Long-poll for one message of the queue; raise when none arrives within the budget."""
    deadline = time.monotonic() + budget_s
    while True:
        got = sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=1, WaitTimeSeconds=2,
            MessageSystemAttributeNames=["ApproximateReceiveCount"], **extra,
        ).get("Messages", [])
        if got:
            return got[0]
        if time.monotonic() > deadline:
            raise AssertionError(f"no message was received within {budget_s:.0f}s")


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """In a FIFO group, a receive with VisibilityTimeout=0 frees the group at once and the next
    receive returns that same head again, never the message behind it, which waits for the delete.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-visibility-timeout.html
    """
    sqs = ctx.client("sqs")
    nonce = uuid.uuid4().hex[:10]
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-sqs-fifoviszero-") + ".fifo",
        Attributes={"FifoQueue": "true", "VisibilityTimeout": "600"},
        tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(
        _gone_ok(lambda: sqs.delete_queue(QueueUrl=url), "AWS.SimpleQueueService.NonExistentQueue")
    )

    head, behind = f"head-{nonce}", f"behind-{nonce}"
    for i, body in enumerate((head, behind)):
        sqs.send_message(QueueUrl=url, MessageBody=body, MessageGroupId="lane",
                         MessageDeduplicationId=f"{nonce}-{i}")

    first = _next(sqs, url, 60.0, VisibilityTimeout=0)
    assert (first["Body"], first["Attributes"]["ApproximateReceiveCount"]) == (head, "1"), (
        f"the first receive should return the group head once received; got "
        f"{first['Body']!r} count {first['Attributes']['ApproximateReceiveCount']!r}"
    )

    again = _next(sqs, url, 60.0)
    assert (again["Body"], again["Attributes"]["ApproximateReceiveCount"]) == (head, "2"), (
        f"after a zero-timeout receive the group must hand out the same head again, not the next "
        f"message; got {again['Body']!r} count {again['Attributes']['ApproximateReceiveCount']!r}"
    )

    # Control: now the head is in flight under the queue's 600 s timeout, so the group is held.
    blocked = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=3).get(
        "Messages", []
    )
    assert blocked == [], (
        f"the group should be held while its head is in flight, yet the receive returned "
        f"{[m['Body'] for m in blocked]!r}"
    )

    sqs.delete_message(QueueUrl=url, ReceiptHandle=again["ReceiptHandle"])
    after = _next(sqs, url, 60.0)
    assert (after["Body"], after["Attributes"]["ApproximateReceiveCount"]) == (behind, "1"), (
        f"deleting the head should release the next message, received once; got "
        f"{after['Body']!r} count {after['Attributes']['ApproximateReceiveCount']!r}"
    )
    sqs.delete_message(QueueUrl=url, ReceiptHandle=after["ReceiptHandle"])

    # Independent read: both deletes took effect.
    deadline = time.monotonic() + 60
    names = ["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"]
    while True:
        a = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=names)["Attributes"]
        counts = (a[names[0]], a[names[1]])
        if counts == ("0", "0") or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert counts == ("0", "0"), f"(visible, in-flight) after both deletes was {counts!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
