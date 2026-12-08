"""fifo-deleted-head-visibility-change-rejected-and-group-stays-open."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fifo-deleted-head-visibility-change-rejected-and-group-stays-open"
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


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _take_one(sqs, url: str, what: str, budget_s: float = 30.0) -> dict:
    """Long-poll single-message receives until one arrives; raises naming ``what`` otherwise."""
    deadline = time.monotonic() + budget_s
    while True:
        got = sqs.receive_message(
            QueueUrl=url,
            MaxNumberOfMessages=1,
            WaitTimeSeconds=2,
            MessageSystemAttributeNames=_SYS_ATTRS,
        ).get("Messages", [])
        if got:
            return got[0]
        if time.monotonic() > deadline:
            raise AssertionError(f"no message arrived within {budget_s}s while waiting for {what}")
        time.sleep(1)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """ChangeMessageVisibility with a deleted FIFO head's receipt handle is refused, and the refusal
    neither revives the head nor re-locks its group: the successor is served next.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/APIReference/API_ChangeMessageVisibility.html
    """
    sqs = ctx.client("sqs")
    name = ctx.unique_name("fifo-gone-") + ".fifo"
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

    group = "ledger"
    head_body, next_body = "ledger-entry-1", "ledger-entry-2"
    for body in (head_body, next_body):
        sqs.send_message(QueueUrl=url, MessageBody=body, MessageGroupId=group)

    head = _take_one(sqs, url, "the group head")
    assert head["Body"] == head_body, f"the first receive should be {head_body!r}, got {head['Body']!r}"
    handle = head["ReceiptHandle"]

    # The legal neighbour: the same call on the head while it is still in flight.
    sqs.change_message_visibility(QueueUrl=url, ReceiptHandle=handle, VisibilityTimeout=_HOLD_S)

    sqs.delete_message(QueueUrl=url, ReceiptHandle=handle)
    got = _refusal(
        lambda: sqs.change_message_visibility(QueueUrl=url, ReceiptHandle=handle, VisibilityTimeout=0)
    )
    code, message = got
    assert code == "InvalidParameterValue", (
        f"visibility change on the deleted head: expected InvalidParameterValue, got {got!r}"
    )
    reason = "Message does not exist or is not available for visibility timeout change"
    assert reason in message, f"visibility change on the deleted head: {reason!r} not in {message!r}"

    successor = _take_one(sqs, url, "the successor after the head's delete")
    assert successor["MessageId"] != head["MessageId"], (
        f"the refused change revived the deleted head {head_body!r}"
    )
    assert successor["Body"] == next_body, (
        f"the group should serve {next_body!r} next, got {successor['Body']!r}"
    )
    assert successor["Attributes"]["ApproximateReceiveCount"] == "1", (
        f"the successor should be on its first receive, got "
        f"{successor['Attributes'].get('ApproximateReceiveCount')!r}"
    )

    # The identical call with a live handle succeeds and hands the successor back.
    sqs.change_message_visibility(
        QueueUrl=url, ReceiptHandle=successor["ReceiptHandle"], VisibilityTimeout=0
    )
    back = _take_one(sqs, url, "the released successor")
    assert back["MessageId"] == successor["MessageId"], (
        f"releasing the successor should return it, got {back['Body']!r}"
    )
    assert back["Attributes"]["ApproximateReceiveCount"] == "2", (
        f"the released successor should count 2 receives, got "
        f"{back['Attributes'].get('ApproximateReceiveCount')!r}"
    )
    sqs.delete_message(QueueUrl=url, ReceiptHandle=back["ReceiptHandle"])


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
