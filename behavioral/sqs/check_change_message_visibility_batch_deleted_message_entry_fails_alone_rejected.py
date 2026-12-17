"""change-message-visibility-batch-deleted-message-entry-fails-alone-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "change-message-visibility-batch-deleted-message-entry-fails-alone-rejected"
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


def _gather(sqs, url, wanted, seen, *, budget_s=60.0):
    """Receive until every body in ``wanted`` arrived, logging every body into ``seen``.

    Returns body -> (receipt handle, receive count) for the bodies received.
    """
    found: dict = {}
    deadline = time.monotonic() + budget_s
    while not set(wanted) <= set(found):
        batch = sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2,
            MessageSystemAttributeNames=["ApproximateReceiveCount"],
        ).get("Messages", [])
        for msg in batch:
            seen.append(msg["Body"])
            found[msg["Body"]] = (msg["ReceiptHandle"], msg["Attributes"]["ApproximateReceiveCount"])
        if not set(wanted) <= set(found) and time.monotonic() > deadline:
            raise AssertionError(f"received {sorted(found)!r} within {budget_s}s, wanted {sorted(wanted)!r}")
    return found


def _depth(sqs, url):
    attrs = sqs.get_queue_attributes(
        QueueUrl=url,
        AttributeNames=["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"],
    )["Attributes"]
    return attrs["ApproximateNumberOfMessages"], attrs["ApproximateNumberOfMessagesNotVisible"]


@tags("axis:rejection", "cap:c2", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A ChangeMessageVisibilityBatch entry whose message was already deleted fails alone at its Id
    as not available, while the entry beside it releases its message for redelivery.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/APIReference/API_ChangeMessageVisibilityBatch.html
    """
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-cmvb-del-")
    url = sqs.create_queue(
        QueueName=name, Attributes={"VisibilityTimeout": "300"}, tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), *_GONE_QUEUE))

    sqs.send_message(QueueUrl=url, MessageBody="kept-body")
    sqs.send_message(QueueUrl=url, MessageBody="removed-body")
    seen: list = []
    held = _gather(sqs, url, {"kept-body", "removed-body"}, seen)
    kept_handle = held["kept-body"][0]
    removed_handle = held["removed-body"][0]
    sqs.delete_message(QueueUrl=url, ReceiptHandle=removed_handle)

    resp = sqs.change_message_visibility_batch(QueueUrl=url, Entries=[
        {"Id": "after-delete", "ReceiptHandle": removed_handle, "VisibilityTimeout": 0},
        {"Id": "in-flight", "ReceiptHandle": kept_handle, "VisibilityTimeout": 0},
    ])
    status = resp["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 200, f"a batch with one refused entry answered HTTP {status!r}, expected 200"
    ok = sorted(e["Id"] for e in resp.get("Successful", []))
    assert ok == ["in-flight"], f"Successful Ids {ok!r}, expected ['in-flight']"
    rows = [(e["Id"], e["Code"], e["SenderFault"], e.get("Message")) for e in resp.get("Failed", [])]
    # A batch entry carries the bare reason, unlike the single call's InvalidParameterValue.
    want = [("after-delete", "ReceiptHandleIsInvalid", True,
             "Message does not exist or is not available for visibility timeout change")]
    assert rows == want, f"Failed rows {rows!r}, expected {want!r}"

    # The accepted entry took effect: its message is back well before the queue's 300 s timeout.
    seen.clear()
    back = _gather(sqs, url, {"kept-body"}, seen)
    assert back["kept-body"][1] == "2", (
        f"the released message came back with receive count {back['kept-body'][1]!r}, expected '2'"
    )
    assert "removed-body" not in seen, f"the deleted message was received again: {seen!r}"
    sqs.delete_message(QueueUrl=url, ReceiptHandle=back["kept-body"][0])

    # Both messages are gone once the released one is deleted.
    deadline = time.monotonic() + 90
    while True:
        depth = _depth(sqs, url)
        if depth == ("0", "0"):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"queue depth (visible, in flight) stayed {depth!r}, expected ('0', '0')")
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
