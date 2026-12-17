"""fifo-delete-message-batch-released-handle-entry-fails-alone-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fifo-delete-message-batch-released-handle-entry-fails-alone-rejected"
GROUP = "batch"
SERVICES = ["sqs"]

_GONE_QUEUE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _collect(sqs, url, wanted, *, budget_s=60.0):
    """Receive until every body in ``wanted`` arrived; body -> (receipt handle, receive count)."""
    found: dict = {}
    deadline = time.monotonic() + budget_s
    while set(found) != set(wanted):
        batch = sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2,
            MessageSystemAttributeNames=["ApproximateReceiveCount"],
        ).get("Messages", [])
        for msg in batch:
            found[msg["Body"]] = (msg["ReceiptHandle"], msg["Attributes"]["ApproximateReceiveCount"])
        if set(found) != set(wanted) and time.monotonic() > deadline:
            raise AssertionError(f"received {sorted(found)!r} within {budget_s}s, wanted {sorted(wanted)!r}")
    return found


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but answered {result!r}")


@tags("axis:rejection", "cap:c2", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """On a FIFO queue, a DeleteMessageBatch entry carrying a handle released before re-receive
    fails alone as expired at its own Id, while the live entry beside it deletes its message.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/APIReference/API_DeleteMessageBatch.html
    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/troubleshooting-api-errors.html
    """
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-dmb-rel-") + ".fifo"
    url = sqs.create_queue(
        QueueName=name,
        Attributes={"FifoQueue": "true", "ContentBasedDeduplication": "true", "VisibilityTimeout": "120"},
        tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), *_GONE_QUEUE))

    sqs.send_message(QueueUrl=url, MessageBody="reissued-body", MessageGroupId="group-r")
    sqs.send_message(QueueUrl=url, MessageBody="settled-body", MessageGroupId="group-s")
    first = _collect(sqs, url, {"reissued-body", "settled-body"})
    stale_handle = first["reissued-body"][0]
    live_handle = first["settled-body"][0]

    # Release one message and receive it again, so its first handle is superseded.
    sqs.change_message_visibility(QueueUrl=url, ReceiptHandle=stale_handle, VisibilityTimeout=0)
    again = _collect(sqs, url, {"reissued-body"})
    fresh_handle, count = again["reissued-body"]
    assert count == "2", f"the released message came back with receive count {count!r}, expected '2'"

    resp = sqs.delete_message_batch(QueueUrl=url, Entries=[
        {"Id": "superseded", "ReceiptHandle": stale_handle},
        {"Id": "current", "ReceiptHandle": live_handle},
    ])
    status = resp["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 200, f"a batch with one refused entry answered HTTP {status!r}, expected 200"
    ok = sorted(e["Id"] for e in resp.get("Successful", []))
    assert ok == ["current"], f"Successful Ids {ok!r}, expected ['current']"
    rows = [(e["Id"], e["Code"], e["SenderFault"], e.get("Message")) for e in resp.get("Failed", [])]
    # A batch entry carries the bare reason, unlike the single call's InvalidParameterValue.
    want = [("superseded", "ReceiptHandleIsInvalid", True, "The receipt handle has expired")]
    assert rows == want, f"Failed rows {rows!r}, expected {want!r}"

    # The refused entry deleted nothing: its message still answers to its current handle.
    sqs.change_message_visibility(QueueUrl=url, ReceiptHandle=fresh_handle, VisibilityTimeout=0)
    third = _collect(sqs, url, {"reissued-body"})
    assert third["reissued-body"][1] == "3", (
        f"the message behind the refused entry came back with receive count "
        f"{third['reissued-body'][1]!r}, expected '3'"
    )

    # The accepted entry really deleted its message: its handle no longer changes visibility.
    code, message = _refusal(lambda: sqs.change_message_visibility(
        QueueUrl=url, ReceiptHandle=live_handle, VisibilityTimeout=0))
    assert code == "InvalidParameterValue", (
        f"visibility change on the deleted message gave code {code!r}, expected 'InvalidParameterValue'"
    )
    # The message echoes the handle between a fixed prefix and the stable reason.
    assert message.startswith("Value ") and message.endswith(
        " for parameter ReceiptHandle is invalid. "
        "Reason: Message does not exist or is not available for visibility timeout change."
    ), f"visibility change on the deleted message gave message {message!r}"

    sqs.delete_message(QueueUrl=url, ReceiptHandle=third["reissued-body"][0])


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
