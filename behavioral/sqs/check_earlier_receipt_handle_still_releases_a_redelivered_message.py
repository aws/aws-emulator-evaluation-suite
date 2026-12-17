"""earlier-receipt-handle-still-releases-a-redelivered-message."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "earlier-receipt-handle-still-releases-a-redelivered-message"
GROUP = "visibility"
SERVICES = ["sqs"]

_HOLD_S = 120


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on every failure but the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _take_one(sqs, url: str) -> dict:
    """One long-polled receive of a single message; an empty answer is returned as ``{}``."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=1, WaitTimeSeconds=20)
    messages = got.get("Messages", [])
    assert len(messages) <= 1, f"asked for one message, received {len(messages)}"
    return messages[0] if messages else {}


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """On a standard queue the receipt handle from an earlier receive stays in force after the
    message is received again: a zero visibility change through it is accepted, not refused as
    MessageNotInflight, and releases the copy the later receiver holds, so it is received once more.
    """
    sqs = ctx.client("sqs")
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-behav-stale-"),
        Attributes={"VisibilityTimeout": str(_HOLD_S)},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))

    sent = sqs.send_message(QueueUrl=url, MessageBody="handed-between-consumers")["MessageId"]

    first = _take_one(sqs, url)
    assert first.get("MessageId") == sent, f"first receive returned {first.get('MessageId')!r}"
    earlier = first["ReceiptHandle"]
    sqs.change_message_visibility(QueueUrl=url, ReceiptHandle=earlier, VisibilityTimeout=0)

    second = _take_one(sqs, url)
    assert second.get("MessageId") == sent, (
        f"the released message was not received again: got {second.get('MessageId')!r}"
    )
    assert second["ReceiptHandle"] != earlier, "the second receive reused the first receipt handle"

    # The second receive hides the message for the queue's timeout; only the earlier handle can
    # make it visible again before that.
    sqs.change_message_visibility(QueueUrl=url, ReceiptHandle=earlier, VisibilityTimeout=0)

    third = _take_one(sqs, url)
    assert third.get("MessageId") == sent, (
        f"a zero visibility change through the earlier handle left the message hidden: "
        f"third receive returned {third.get('MessageId')!r}"
    )
    assert third.get("Body") == "handed-between-consumers", f"body came back as {third.get('Body')!r}"

    sqs.delete_message(QueueUrl=url, ReceiptHandle=third["ReceiptHandle"])


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
