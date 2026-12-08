"""fifo-group-head-released-at-zero-visibility-precedes-its-successor."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fifo-group-head-released-at-zero-visibility-precedes-its-successor"
GROUP = "fifo"
SERVICES = ["sqs"]

_HOLD_S = 120
_SYS_ATTRS = ["ApproximateReceiveCount", "MessageGroupId"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on any failure but the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _receive_until(sqs, url: str, limit: int, what: str, budget_s: float = 30.0) -> list:
    """Long-poll receives until one returns messages; raises naming ``what`` when none arrive."""
    deadline = time.monotonic() + budget_s
    while True:
        got = sqs.receive_message(
            QueueUrl=url,
            MaxNumberOfMessages=limit,
            WaitTimeSeconds=2,
            MessageSystemAttributeNames=_SYS_ATTRS,
        ).get("Messages", [])
        if got:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"no message arrived within {budget_s}s while waiting for {what}")
        time.sleep(1)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """While a FIFO group's head is in flight its successor is withheld but another group is served;
    a zero visibility timeout hands back the same head, and only its delete releases the successor.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/FIFO-queues-understanding-logic.html
    """
    sqs = ctx.client("sqs")
    name = ctx.unique_name("fifo-head-") + ".fifo"
    url = sqs.create_queue(
        QueueName=name,
        Attributes={
            "FifoQueue": "true",
            "ContentBasedDeduplication": "true",
            "VisibilityTimeout": str(_HOLD_S),
        },
    )["QueueUrl"]
    ctx.on_cleanup(
        _teardown(
            lambda u=url: sqs.delete_queue(QueueUrl=u),
            "AWS.SimpleQueueService.NonExistentQueue",
            "QueueDoesNotExist",
        )
    )

    locked, other = "orders", "audit"
    head_body, next_body, other_body = "orders-step-1", "orders-step-2", "audit-step-1"
    for body in (head_body, next_body):
        sqs.send_message(QueueUrl=url, MessageBody=body, MessageGroupId=locked)

    first = _receive_until(sqs, url, 1, "the head of the only group")
    assert [m["Body"] for m in first] == [head_body], (
        f"the first receive should hand out {head_body!r}, got {[m['Body'] for m in first]!r}"
    )
    head = first[0]

    sqs.send_message(QueueUrl=url, MessageBody=other_body, MessageGroupId=other)
    served = _receive_until(sqs, url, 10, "the message of the second group")
    assert [m["Body"] for m in served] == [other_body], (
        f"with {head_body!r} in flight only {other_body!r} may be served, "
        f"got {[m['Body'] for m in served]!r}"
    )
    assert served[0]["Attributes"]["MessageGroupId"] == other, (
        f"served message names group {served[0]['Attributes'].get('MessageGroupId')!r}, not {other!r}"
    )
    sqs.delete_message(QueueUrl=url, ReceiptHandle=served[0]["ReceiptHandle"])

    sqs.change_message_visibility(
        QueueUrl=url, ReceiptHandle=head["ReceiptHandle"], VisibilityTimeout=0
    )
    again = _receive_until(sqs, url, 1, "the released head")
    assert again[0]["MessageId"] == head["MessageId"], (
        f"releasing the head should return it, not {again[0]['Body']!r}"
    )
    assert again[0]["Attributes"]["ApproximateReceiveCount"] == "2", (
        f"the re-received head should count 2 receives, got "
        f"{again[0]['Attributes'].get('ApproximateReceiveCount')!r}"
    )

    sqs.delete_message(QueueUrl=url, ReceiptHandle=again[0]["ReceiptHandle"])
    successor = _receive_until(sqs, url, 10, "the successor after the head's delete")
    assert [m["Body"] for m in successor] == [next_body], (
        f"after deleting the head only {next_body!r} should remain, "
        f"got {[m['Body'] for m in successor]!r}"
    )
    assert successor[0]["Attributes"]["ApproximateReceiveCount"] == "1", (
        f"the successor was never handed out before, yet counts "
        f"{successor[0]['Attributes'].get('ApproximateReceiveCount')!r} receives"
    )
    assert successor[0]["Attributes"]["MessageGroupId"] == locked, (
        f"successor names group {successor[0]['Attributes'].get('MessageGroupId')!r}, not {locked!r}"
    )
    sqs.delete_message(QueueUrl=url, ReceiptHandle=successor[0]["ReceiptHandle"])

    deadline = time.monotonic() + 60
    while True:
        attrs = sqs.get_queue_attributes(
            QueueUrl=url,
            AttributeNames=["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"],
        )["Attributes"]
        counts = (attrs["ApproximateNumberOfMessages"], attrs["ApproximateNumberOfMessagesNotVisible"])
        if counts == ("0", "0"):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"queue should drain to (0 visible, 0 in flight), still {counts!r}")
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
