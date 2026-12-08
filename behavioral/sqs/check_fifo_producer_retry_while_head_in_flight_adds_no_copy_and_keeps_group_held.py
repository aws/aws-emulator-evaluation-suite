"""fifo-producer-retry-while-head-in-flight-adds-no-copy-and-keeps-group-held."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fifo-producer-retry-while-head-in-flight-adds-no-copy-and-keeps-group-held"
GROUP = "fifo"
SERVICES = ["sqs"]

_GONE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on any failure but the resource's not-found."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _first_receive(sqs, url: str, *, budget_s: float = 30.0) -> dict:
    """The first message a bounded series of long polls returns."""
    deadline = time.monotonic() + budget_s
    while True:
        msgs = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=1, WaitTimeSeconds=2,
                                   VisibilityTimeout=120).get("Messages", [])
        if msgs:
            return msgs[0]
        if time.monotonic() > deadline:
            raise AssertionError(f"no message became receivable within {budget_s}s")


def _drain(sqs, url: str, *, budget_s: float = 60.0) -> list:
    """Messages received then deleted, in order, until two long polls in a row return none."""
    out: list = []
    idle = 0
    deadline = time.monotonic() + budget_s
    while idle < 2:
        if time.monotonic() > deadline:
            raise AssertionError(f"drain did not settle within {budget_s}s; {len(out)} so far")
        msgs = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2,
                                   MessageSystemAttributeNames=["ApproximateReceiveCount"]
                                   ).get("Messages", [])
        idle = 0 if msgs else idle + 1
        for msg in msgs:
            out.append(msg)
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return out


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A FIFO producer retry of a message a consumer holds in flight is absorbed: no second copy
    appears, the group stays held behind the in-flight head, and once released the same message
    is redelivered before the next one.
    """
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-inflightretry-") + ".fifo"
    url = sqs.create_queue(
        QueueName=name, Attributes={"FifoQueue": "true"}, tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), *_GONE))

    head_body, next_body = f"head-{name}", f"next-{name}"
    sent = sqs.send_message(QueueUrl=url, MessageBody=head_body, MessageGroupId="g",
                            MessageDeduplicationId="head")

    held = _first_receive(sqs, url)
    assert held["MessageId"] == sent["MessageId"], "the first receive did not return the head message"

    again = sqs.send_message(QueueUrl=url, MessageBody=head_body, MessageGroupId="g",
                             MessageDeduplicationId="head")
    assert again["MessageId"] == sent["MessageId"], (
        f"retry while in flight returned MessageId {again['MessageId']!r}, expected the original"
    )
    sqs.send_message(QueueUrl=url, MessageBody=next_body, MessageGroupId="g",
                     MessageDeduplicationId="next")

    # The head is in flight for 120 s, so its group must yield nothing to a second consumer.
    blocked = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                                  WaitTimeSeconds=5).get("Messages", [])
    assert blocked == [], (
        f"group with an in-flight head returned {[m['Body'] for m in blocked]!r}"
    )

    sqs.change_message_visibility(QueueUrl=url, ReceiptHandle=held["ReceiptHandle"],
                                  VisibilityTimeout=0)
    delivered = _drain(sqs, url)
    bodies = [m["Body"] for m in delivered]
    assert bodies == [head_body, next_body], (
        f"after release the group delivered {bodies!r}, expected {[head_body, next_body]!r}"
    )
    assert delivered[0]["MessageId"] == sent["MessageId"], "the released head came back under a new id"
    count = delivered[0]["Attributes"]["ApproximateReceiveCount"]
    assert count == "2", f"redelivered head has ApproximateReceiveCount {count!r}, expected '2'"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
