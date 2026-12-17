"""delete-message-with-a-message-id-or-cut-receipt-handle-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-message-with-a-message-id-or-cut-receipt-handle-rejected"
GROUP = "receipt-handles"
SERVICES = ["sqs"]

_BODY = "kept-after-refused-deletes"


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


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected DeleteMessage to be refused, but it succeeded: {result!r}")


def _take_one(sqs, url: str) -> dict:
    """One long-polled receive of a single message; an empty answer is returned as ``{}``."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=1, WaitTimeSeconds=20)
    messages = got.get("Messages", [])
    assert len(messages) <= 1, f"asked for one message, received {len(messages)}"
    return messages[0] if messages else {}


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """DeleteMessage refuses a MessageId passed as the receipt handle, and the first half of a real
    receipt handle, as ReceiptHandleIsInvalid; the message survives both and its real handle works.
    """
    sqs = ctx.client("sqs")
    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-behav-rh-"))["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))

    message_id = sqs.send_message(QueueUrl=url, MessageBody=_BODY)["MessageId"]
    held = _take_one(sqs, url)
    assert held.get("MessageId") == message_id, f"receive returned {held.get('MessageId')!r}"
    handle = held["ReceiptHandle"]

    by_id = _refusal(lambda: sqs.delete_message(QueueUrl=url, ReceiptHandle=message_id))
    assert by_id == ("ReceiptHandleIsInvalid", "The input receipt handle is invalid."), (
        f"a MessageId used as the receipt handle answered {by_id!r}"
    )

    # The refusal quotes the handle it was sent; grade the fixed wording on either side of it.
    cut = handle[: len(handle) // 2]
    code, message = _refusal(lambda: sqs.delete_message(QueueUrl=url, ReceiptHandle=cut))
    assert code == "ReceiptHandleIsInvalid", f"half of a real receipt handle answered {code!r}"
    assert message.startswith('The input receipt handle "') and message.endswith(
        '" is not a valid receipt handle.'
    ), f"half of a real receipt handle answered {message!r}"

    # The real handle still controls the message: release it and receive it again.
    sqs.change_message_visibility(QueueUrl=url, ReceiptHandle=handle, VisibilityTimeout=0)
    again = _take_one(sqs, url)
    assert again.get("MessageId") == message_id, (
        f"after two refused deletes the message was not received again: {again.get('MessageId')!r}"
    )
    assert again.get("Body") == _BODY, f"body came back as {again.get('Body')!r}"
    sqs.delete_message(QueueUrl=url, ReceiptHandle=again["ReceiptHandle"])


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
