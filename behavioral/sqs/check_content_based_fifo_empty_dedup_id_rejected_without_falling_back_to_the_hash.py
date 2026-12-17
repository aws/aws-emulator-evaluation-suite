"""content-based-fifo-empty-dedup-id-rejected-without-falling-back-to-the-hash."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'content-based-fifo-empty-dedup-id-rejected-without-falling-back-to-the-hash'
GROUP = 'fifo-deduplication'
SERVICES = ['sqs']

_GONE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")
_RULE = ("MessageDeduplicationId can only include alphanumeric and punctuation characters. "
         "1 to 128 in length")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the queue's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an unexpected success raises, quoting it."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the send was expected to be refused, but it succeeded: {result!r}")


def _bodies(sqs, url: str, want: int) -> list[str]:
    """Every body on the queue, deleted as read, once ``want`` arrived and two polls came back empty."""
    seen: list[str] = []
    quiet = 0
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline and quiet < 2:
        got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                                  WaitTimeSeconds=2).get("Messages", [])
        for m in got:
            seen.append(m["Body"])
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
        quiet = quiet + 1 if not got and len(seen) >= want else 0
    return seen


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An empty MessageDeduplicationId on a content-based FIFO queue is refused, single and batched,
    rather than read as absent; the same body sent with no id, or a one-character id, is enqueued.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/APIReference/API_SendMessage.html
    """
    sqs = ctx.client("sqs")
    run_id = uuid.uuid4().hex[:10]
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-cbd-") + ".fifo",
        Attributes={"FifoQueue": "true", "ContentBasedDeduplication": "true"},
        tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), *_GONE))

    hashed = f"hashed body {run_id}"
    single = _refusal(lambda: sqs.send_message(
        QueueUrl=url, MessageBody=hashed, MessageGroupId="g", MessageDeduplicationId=""))
    assert single == ("InvalidParameterValue",
                      f"Value  for parameter MessageDeduplicationId is invalid. Reason: {_RULE}."), (
        f"SendMessage with an empty MessageDeduplicationId gave {single!r}")

    batched = _refusal(lambda: sqs.send_message_batch(QueueUrl=url, Entries=[
        {"Id": "valid", "MessageBody": f"batch neighbour {run_id}", "MessageGroupId": "g"},
        {"Id": "empty", "MessageBody": f"batch empty id {run_id}", "MessageGroupId": "g",
         "MessageDeduplicationId": ""},
    ]))
    assert batched == ("InvalidParameterValue", _RULE), (
        f"SendMessageBatch with one empty MessageDeduplicationId entry gave {batched!r}")

    # The refused sends consumed nothing: the body's hash and the batch neighbour are both unused.
    fallback = sqs.send_message(QueueUrl=url, MessageBody=hashed, MessageGroupId="g")
    assert fallback.get("MessageId"), f"an id-less send of the refused body was not accepted: {fallback!r}"
    short = f"one character id {run_id}"
    sqs.send_message(QueueUrl=url, MessageBody=short, MessageGroupId="g",
                     MessageDeduplicationId="x")
    neighbour = sqs.send_message_batch(QueueUrl=url, Entries=[
        {"Id": "valid", "MessageBody": f"batch neighbour {run_id}", "MessageGroupId": "g"}])
    assert [e["Id"] for e in neighbour.get("Successful", [])] == ["valid"] and not neighbour.get(
        "Failed"), f"the batch neighbour alone was not accepted: {neighbour!r}"

    bodies = _bodies(sqs, url, 3)
    expected = [hashed, short, f"batch neighbour {run_id}"]
    assert bodies == expected, (
        f"only the three accepted sends may be on the queue, in send order: got {bodies!r}, "
        f"expected {expected!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
