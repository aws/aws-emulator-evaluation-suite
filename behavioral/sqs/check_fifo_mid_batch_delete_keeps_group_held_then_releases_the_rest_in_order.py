"""fifo-mid-batch-delete-keeps-group-held-then-releases-the-rest-in-order."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fifo-mid-batch-delete-keeps-group-held-then-releases-the-rest-in-order"
GROUP = "fifo-ordering"
SERVICES = ["sqs"]

_SENT = ("step-a", "step-b", "step-c", "step-d", "step-e")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes are swallowed."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _receive(sqs, url: str, most: int, wait: int) -> list:
    resp = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=most, WaitTimeSeconds=wait,
                               VisibilityTimeout=120,
                               MessageSystemAttributeNames=["ApproximateReceiveCount"])
    return resp.get("Messages", [])


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Deleting one message out of an in-flight FIFO batch keeps its group held for the rest;
    releasing them redelivers the batch's survivors, then the unreceived tail, in send order.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/FIFO-queues-understanding-logic.html
    """
    sqs = ctx.client("sqs")
    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-fifohold-") + ".fifo",
                           Attributes={"FifoQueue": "true"},
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))

    for index, body in enumerate(_SENT):
        sqs.send_message(QueueUrl=url, MessageBody=body, MessageGroupId="orders",
                         MessageDeduplicationId=f"dedup-{index}")

    # At most three, so at least two messages stay visible behind the held group.
    batch = _receive(sqs, url, 3, 10)
    bodies = [m["Body"] for m in batch]
    assert len(bodies) >= 2 and bodies == list(_SENT[: len(bodies)]), (
        f"first receive returned {bodies!r}; expected a send-order prefix of at least two"
    )

    dropped = batch[1]
    sqs.delete_message(QueueUrl=url, ReceiptHandle=dropped["ReceiptHandle"])
    held = _receive(sqs, url, 10, 5)
    assert held == [], (
        f"with {len(batch) - 1} message(s) still in flight the group yielded "
        f"{[m['Body'] for m in held]!r}"
    )

    survivors = [m for m in batch if m is not dropped]
    for msg in survivors:
        sqs.change_message_visibility(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"],
                                      VisibilityTimeout=0)

    order: list = []
    counts: dict = {}
    for _ in range(15):
        page = _receive(sqs, url, 10, 2)
        for msg in page:
            order.append(msg["Body"])
            counts[msg["Body"]] = msg["Attributes"]["ApproximateReceiveCount"]
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
        if len(order) >= len(_SENT) - 1 and not page:
            break
        time.sleep(1)

    expected = [b for b in _SENT if b != dropped["Body"]]
    assert order == expected, (
        f"after the release the group delivered {order!r}; expected {expected!r} with the deleted "
        f"{dropped['Body']!r} never returned"
    )
    released = {m["Body"] for m in survivors}
    want_counts = {b: ("2" if b in released else "1") for b in expected}
    assert counts == want_counts, (
        f"receive counts were {counts!r}; expected {want_counts!r} (released messages twice)"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
