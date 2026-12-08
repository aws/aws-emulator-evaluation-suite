"""receive-with-zero-visibility-timeout-leaves-the-message-receivable-and-undeleted."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "receive-with-zero-visibility-timeout-leaves-the-message-receivable-and-undeleted"
GROUP = "visibility"
SERVICES = ["sqs"]

_QUEUE_VISIBILITY_S = "600"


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


def _pull(sqs, url: str, message_id: str, budget_s: float, **extra) -> dict:
    """Long-poll until the message with ``message_id`` is returned; raise when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        for m in sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=1, WaitTimeSeconds=2,
            MessageSystemAttributeNames=["ApproximateReceiveCount"], **extra,
        ).get("Messages", []):
            if m["MessageId"] == message_id:
                return m
        if time.monotonic() > deadline:
            raise AssertionError(f"message was not received within {budget_s:.0f}s")


def _settle(sqs, url: str, want: tuple[str, str], label: str, budget_s: float = 60.0) -> None:
    """Poll the (visible, in-flight) counters until they equal ``want``; raise with the last pair."""
    names = ["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"]
    deadline = time.monotonic() + budget_s
    while True:
        a = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=names)["Attributes"]
        seen = (a[names[0]], a[names[1]])
        if seen == want:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"{label}: (visible, in-flight) stayed {seen!r}, expected {want!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A received message is not deleted: under the queue's timeout it goes in flight and is hidden,
    while a receive with VisibilityTimeout=0 leaves it visible to the next receive, count 2.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-visibility-timeout.html
    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/APIReference/API_ReceiveMessage.html
    """
    sqs = ctx.client("sqs")
    nonce = uuid.uuid4().hex[:10]
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-sqs-viszero-"),
        Attributes={"VisibilityTimeout": _QUEUE_VISIBILITY_S},
        tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(
        _gone_ok(lambda: sqs.delete_queue(QueueUrl=url), "AWS.SimpleQueueService.NonExistentQueue")
    )

    # Twin control: a receive under the queue's 600 s timeout puts the message in flight.
    held_id = sqs.send_message(QueueUrl=url, MessageBody=f"held-{nonce}")["MessageId"]
    held = _pull(sqs, url, held_id, budget_s=60.0)
    _settle(sqs, url, ("0", "1"), "after a receive under the queue timeout")
    hidden = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=3).get(
        "Messages", []
    )
    assert hidden == [], (
        f"an in-flight message inside its {_QUEUE_VISIBILITY_S}s timeout was handed out again: "
        f"{[m['Body'] for m in hidden]!r}"
    )
    sqs.delete_message(QueueUrl=url, ReceiptHandle=held["ReceiptHandle"])
    _settle(sqs, url, ("0", "0"), "after deleting the in-flight control")

    # Subject: VisibilityTimeout=0 on the receive itself; nothing deletes the message.
    body = f"released-{nonce}"
    mid = sqs.send_message(QueueUrl=url, MessageBody=body)["MessageId"]
    first = _pull(sqs, url, mid, budget_s=60.0, VisibilityTimeout=0)
    assert first["Attributes"]["ApproximateReceiveCount"] == "1", (
        f"first receive count was {first['Attributes']['ApproximateReceiveCount']!r}, expected '1'"
    )
    second = _pull(sqs, url, mid, budget_s=60.0)
    assert (second["Body"], second["Attributes"]["ApproximateReceiveCount"]) == (body, "2"), (
        f"the zero-timeout receive should leave the message in the queue for the next receive; "
        f"got body {second['Body']!r} with count {second['Attributes']['ApproximateReceiveCount']!r}"
    )
    assert second["ReceiptHandle"] != first["ReceiptHandle"], (
        "each receive of the message must issue a new receipt handle, but both were equal"
    )
    _settle(sqs, url, ("0", "1"), "after the second receive under the queue timeout")

    # Only an explicit delete removes it.
    sqs.delete_message(QueueUrl=url, ReceiptHandle=second["ReceiptHandle"])
    _settle(sqs, url, ("0", "0"), "after deleting the twice-received message")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
