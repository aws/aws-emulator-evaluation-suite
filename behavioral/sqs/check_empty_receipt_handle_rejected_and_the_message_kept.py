"""empty-receipt-handle-rejected-and-the-message-kept."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "empty-receipt-handle-rejected-and-the-message-kept"
GROUP = "receipt-handles"
SERVICES = ["sqs"]

_GONE = "AWS.SimpleQueueService.NonExistentQueue"
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the queue's not-found code counts as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises, quoting the response."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused, but it returned {result!r}")


def _counts(sqs, url) -> tuple[str, str]:
    attrs = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=[
        "ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"])["Attributes"]
    return attrs["ApproximateNumberOfMessages"], attrs["ApproximateNumberOfMessagesNotVisible"]


def _settles(sqs, url, want: tuple[str, str], what: str) -> None:
    """Poll the approximate (visible, in flight) counts until they read ``want``."""
    deadline = time.monotonic() + 60
    got = _counts(sqs, url)
    while got != want:
        assert time.monotonic() < deadline, f"{what}: counts stayed {got!r}, expected {want!r}"
        time.sleep(2)
        got = _counts(sqs, url)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """An empty ReceiptHandle is refused as a missing parameter by DeleteMessage and
    ChangeMessageVisibility, fails alone inside the batch forms, and leaves the message in flight.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/APIReference/API_DeleteMessage.html
    """
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-emptyrh-")
    url = sqs.create_queue(QueueName=name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), _GONE))
    off = ctx.published_url_mismatch(
        url, labels=("sqs", ctx.region), path=rf"/{ctx.account}/{re.escape(name)}"
    )
    assert off is None, f"CreateQueue returned a QueueUrl not of the queue's form: {off}"

    sent_id = sqs.send_message(QueueUrl=url, MessageBody="held-message")["MessageId"]
    assert isinstance(sent_id, str) and re.fullmatch(_UUID, sent_id), (
        f"SendMessage returned a MessageId that is not a UUID: {sent_id!r}"
    )
    taken: list = []
    deadline = time.monotonic() + 60
    while not taken:
        assert time.monotonic() < deadline, "the sent message was never received"
        taken = sqs.receive_message(
            QueueUrl=url, WaitTimeSeconds=2, VisibilityTimeout=300).get("Messages", [])
    assert taken[0]["MessageId"] == sent_id, "the receive returned a message the check never sent"
    handle = taken[0]["ReceiptHandle"]
    assert isinstance(handle, str) and 0 < len(handle) <= 1024, (
        f"the receive returned a ReceiptHandle that is not a string of 1 to 1024 characters: "
        f"{type(handle).__name__} of length {len(handle) if isinstance(handle, str) else 'n/a'}"
    )
    missing = "The request must contain the parameter ReceiptHandle."

    got = _refusal(lambda: sqs.delete_message(QueueUrl=url, ReceiptHandle=""))
    assert got == ("MissingParameter", missing), f"DeleteMessage with an empty handle: {got!r}"
    got = _refusal(lambda: sqs.change_message_visibility(
        QueueUrl=url, ReceiptHandle="", VisibilityTimeout=0))
    assert got == ("MissingParameter", missing), (
        f"ChangeMessageVisibility with an empty handle: {got!r}"
    )

    # The empty entry fails alone; its real sibling keeps the message hidden.
    vis = sqs.change_message_visibility_batch(QueueUrl=url, Entries=[
        {"Id": "blank", "ReceiptHandle": "", "VisibilityTimeout": 0},
        {"Id": "real", "ReceiptHandle": handle, "VisibilityTimeout": 300},
    ])
    failed = [(f["Id"], f["Code"], f["Message"], f["SenderFault"]) for f in vis.get("Failed", [])]
    assert failed == [("blank", "ReceiptHandleIsInvalid", missing, True)], (
        f"ChangeMessageVisibilityBatch failures were {failed!r}"
    )
    assert [e["Id"] for e in vis.get("Successful", [])] == ["real"], (
        f"ChangeMessageVisibilityBatch successes were {vis.get('Successful')!r}"
    )
    _settles(sqs, url, ("0", "1"), "after the refused empty handles the message must stay in flight")

    gone = sqs.delete_message_batch(QueueUrl=url, Entries=[
        {"Id": "blank", "ReceiptHandle": ""},
        {"Id": "real", "ReceiptHandle": handle},
    ])
    failed = [(f["Id"], f["Code"], f["Message"], f["SenderFault"]) for f in gone.get("Failed", [])]
    assert failed == [("blank", "ReceiptHandleIsInvalid", missing, True)], (
        f"DeleteMessageBatch failures were {failed!r}"
    )
    assert [e["Id"] for e in gone.get("Successful", [])] == ["real"], (
        f"DeleteMessageBatch successes were {gone.get('Successful')!r}"
    )
    _settles(sqs, url, ("0", "0"), "the real handle's delete must remove the message")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
