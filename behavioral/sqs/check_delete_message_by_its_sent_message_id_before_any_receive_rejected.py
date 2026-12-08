"""delete-message-by-its-sent-message-id-before-any-receive-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-message-by-its-sent-message-id-before-any-receive-rejected"
GROUP = "receipt-handles"
SERVICES = ["sqs"]


def _drop_queue(sqs, url):
    def run_undo() -> None:
        try:
            sqs.delete_queue(QueueUrl=url)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AWS.SimpleQueueService.NonExistentQueue":
                raise

    return run_undo


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises naming its result."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected DeleteMessage to be refused, it returned {result!r}")


def _counts(sqs, url):
    attrs = sqs.get_queue_attributes(
        QueueUrl=url,
        AttributeNames=["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"],
    )["Attributes"]
    return attrs["ApproximateNumberOfMessages"], attrs["ApproximateNumberOfMessagesNotVisible"]


def _counts_reach(sqs, url, want, budget_s=60.0):
    deadline = time.monotonic() + budget_s
    while True:
        seen = _counts(sqs, url)
        if seen == want:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"(visible, in flight) stayed {seen!r}, expected {want!r}")
        time.sleep(1)


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A message is deleted only by a receipt handle a receive issued: the MessageId SendMessage
    returned is refused by DeleteMessage and DeleteMessageBatch, and the message stays unreceived.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/APIReference/API_DeleteMessage.html
    """
    sqs = ctx.client("sqs")
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-delbyid-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(_drop_queue(sqs, url))

    message_id = sqs.send_message(QueueUrl=url, MessageBody="sent-not-received")["MessageId"]
    _counts_reach(sqs, url, ("1", "0"))

    got = _refusal(lambda: sqs.delete_message(QueueUrl=url, ReceiptHandle=message_id))
    assert got == ("ReceiptHandleIsInvalid", "The input receipt handle is invalid."), f"DeleteMessage with the MessageId as its handle answered {got!r}"

    batch = sqs.delete_message_batch(
        QueueUrl=url, Entries=[{"Id": "by-message-id", "ReceiptHandle": message_id}]
    )
    assert batch.get("Successful", []) == [], f"batch delete reported success: {batch!r}"
    failed = [(f["Id"], f["Code"], f["SenderFault"]) for f in batch.get("Failed", [])]
    assert failed == [("by-message-id", "ReceiptHandleIsInvalid", True)], (
        f"batch delete by MessageId failed as {batch.get('Failed')!r}"
    )

    # The message was neither deleted nor delivered by those calls.
    held = sqs.receive_message(
        QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=20,
        MessageSystemAttributeNames=["ApproximateReceiveCount"],
    ).get("Messages", [])
    assert [(m["MessageId"], m["Body"]) for m in held] == [(message_id, "sent-not-received")], (
        f"the first receive after the refused deletes returned {held!r}"
    )
    count = held[0]["Attributes"]["ApproximateReceiveCount"]
    assert count == "1", f"first receive reported ApproximateReceiveCount {count!r}"
    handle = held[0]["ReceiptHandle"]
    assert handle != message_id, "the receipt handle a receive issued equals the MessageId"

    # Control: the handle the receive issued deletes it.
    sqs.delete_message(QueueUrl=url, ReceiptHandle=handle)
    _counts_reach(sqs, url, ("0", "0"))
    after = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2)
    assert after.get("Messages", []) == [], f"a deleted message came back: {after.get('Messages')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
