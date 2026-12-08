"""delete-message-batch-with-both-receipt-handles-of-one-message-removes-it."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-message-batch-with-both-receipt-handles-of-one-message-removes-it"
GROUP = "receipt-handles"
SERVICES = ["sqs"]

_GONE = "AWS.SimpleQueueService.NonExistentQueue"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises unless it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_s(ctx, cap_s: float) -> float:
    """A wait bounded by the runner's remaining time so it fails with its own message."""
    left = ctx.time_left()
    return max(5.0, min(cap_s, (cap_s if left is None else left) - 10.0))


def _receive_one(sqs, url, message_id, visibility, ctx) -> dict:
    """Receive until ``message_id`` arrives, hiding it for ``visibility`` seconds."""
    deadline = time.monotonic() + _wait_s(ctx, 40.0)
    while time.monotonic() < deadline:
        got = sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=1, WaitTimeSeconds=2,
            VisibilityTimeout=visibility, MessageSystemAttributeNames=["ApproximateReceiveCount"],
        ).get("Messages", [])
        if got and got[0]["MessageId"] == message_id:
            return got[0]
    raise AssertionError(f"the sent message was not received within the wait (visibility {visibility})")


def _visibility_refusal(sqs, url, handle) -> tuple[str, str]:
    """(code, message) of ChangeMessageVisibility on ``handle``; an acceptance raises."""
    try:
        sqs.change_message_visibility(QueueUrl=url, ReceiptHandle=handle, VisibilityTimeout=0)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the newest receipt handle still changes visibility after the batch delete")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A DeleteMessageBatch naming both the stale and the newest receipt handle of one message
    succeeds for both entries and removes the message, so its newest handle no longer acts on it.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/APIReference/API_DeleteMessage.html
    """
    sqs = ctx.client("sqs")
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-twohandles-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), _GONE))

    message_id = sqs.send_message(QueueUrl=url, MessageBody="one message, two receipts")["MessageId"]

    # Visibility 0 leaves the message visible, so the next receive delivers it again.
    first = _receive_one(sqs, url, message_id, 0, ctx)
    second = _receive_one(sqs, url, message_id, 120, ctx)
    assert first["ReceiptHandle"] != second["ReceiptHandle"], (
        "two receives of one message returned the same receipt handle"
    )
    assert second["Attributes"]["ApproximateReceiveCount"] == "2", (
        f"second delivery reported ApproximateReceiveCount "
        f"{second['Attributes'].get('ApproximateReceiveCount')!r}, expected '2'"
    )

    # The newest handle changes visibility while the message is in flight, before any delete.
    try:
        sqs.change_message_visibility(
            QueueUrl=url, ReceiptHandle=second["ReceiptHandle"], VisibilityTimeout=120
        )
    except ClientError as exc:
        raise AssertionError(
            f"ChangeMessageVisibility on the live newest handle was refused: "
            f"{exc.response['Error']['Code']} {exc.response['Error'].get('Message', '')!r}"
        ) from exc

    out = sqs.delete_message_batch(
        QueueUrl=url,
        Entries=[
            {"Id": "stale", "ReceiptHandle": first["ReceiptHandle"]},
            {"Id": "newest", "ReceiptHandle": second["ReceiptHandle"]},
        ],
    )
    ok = sorted(e["Id"] for e in out.get("Successful", []))
    failed = out.get("Failed", [])
    assert ok == ["newest", "stale"] and failed == [], (
        f"batch delete answered Successful {ok!r}, Failed {failed!r}; expected both entries to succeed"
    )

    code, message = _visibility_refusal(sqs, url, second["ReceiptHandle"])
    # The handle sits between the fixed prefix and the fixed reason and is not matched.
    reason = (
        " for parameter ReceiptHandle is invalid. "
        "Reason: Message does not exist or is not available for visibility timeout change."
    )
    assert code == "InvalidParameterValue" and message.startswith("Value ") and message.endswith(reason), (
        f"ChangeMessageVisibility on the deleted message answered {code!r} {message!r}"
    )

    deadline = time.monotonic() + _wait_s(ctx, 90.0)
    names = ["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"]
    while True:
        attrs = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=names)["Attributes"]
        counts = (attrs.get(names[0]), attrs.get(names[1]))
        if counts == ("0", "0"):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"queue counters never reached (visible 0, in flight 0): {counts!r}")
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
