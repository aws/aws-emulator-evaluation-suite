"""fifo-duplicate-sent-while-original-in-flight-is-never-queued."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fifo-duplicate-sent-while-original-in-flight-is-never-queued"
GROUP = "fifo"
SERVICES = ["sqs"]

_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises unless the failure is a not-found code."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _receive(sqs, url, **kw) -> list:
    return sqs.receive_message(
        QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1,
        MessageSystemAttributeNames=["ApproximateReceiveCount", "MessageDeduplicationId"], **kw,
    ).get("Messages", [])


def _latency(observe, *, budget_s: float):
    """``(seconds, result)`` until ``observe()`` first returns something truthy."""
    start = time.monotonic()
    while True:
        result = observe()
        if result:
            return time.monotonic() - start, result
        if time.monotonic() - start > budget_s:
            raise AssertionError(f"nothing was received in {budget_s}s")
        time.sleep(1)


def _queue_counts(sqs, url) -> tuple:
    """The queue's visible, in-flight and delayed message counts."""
    a = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=[
        "ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible",
        "ApproximateNumberOfMessagesDelayed"])["Attributes"]
    return (a["ApproximateNumberOfMessages"], a["ApproximateNumberOfMessagesNotVisible"],
            a["ApproximateNumberOfMessagesDelayed"])


def _converges(read, want, *, budget_s: float, what: str):
    """Poll ``read()`` until it equals ``want``; raise naming the last value otherwise."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: expected {want!r} within {budget_s}s, last read {got!r}")
        time.sleep(1)


def _absent_for(observe, latency_s: float, *, factor: float = 3.0, floor_s: float = 10.0) -> list:
    """Everything ``observe()`` returned over ``max(floor_s, factor * latency_s)`` seconds."""
    deadline = time.monotonic() + max(floor_s, factor * latency_s)
    seen: list = []
    while True:
        seen.extend(observe())
        if time.monotonic() >= deadline:
            return seen
        time.sleep(1)


@tags("axis:negative-delivery", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A FIFO send repeating the deduplication id of a message that is received but not deleted
    is accepted yet never queued: the original alone is redelivered, and once it is deleted the
    group yields nothing while a fresh id in the same group is still delivered.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/FIFO-queues-exactly-once-processing.html
    """
    sqs = ctx.client("sqs")
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-dupinflight-") + ".fifo",
        Attributes={"FifoQueue": "true", "VisibilityTimeout": "30"},
        tags={"sim2real": "dup-in-flight"},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))

    token = uuid.uuid4().hex[:10]
    dedup = f"order-{token}"
    original = sqs.send_message(QueueUrl=url, MessageBody=f"original-{token}",
                                MessageGroupId="orders", MessageDeduplicationId=dedup)
    assert _UUID.fullmatch(original["MessageId"]), (
        f"MessageId is not UUID-shaped: {original['MessageId']!r}")
    assert original["SequenceNumber"].isdigit(), (
        f"SequenceNumber is not a digit string: {original['SequenceNumber']!r}")

    _, first = _latency(lambda: _receive(sqs, url), budget_s=30)
    assert [m["Body"] for m in first] == [f"original-{token}"], (
        f"first receive must return the original alone, got {[m['Body'] for m in first]!r}")

    # The original is in flight now; the repeat send lands while it is held.
    repeat = sqs.send_message(QueueUrl=url, MessageBody=f"repeat-{token}",
                              MessageGroupId="orders", MessageDeduplicationId=dedup)
    assert repeat["MessageId"] == original["MessageId"], (
        "a send repeating an in-flight message's deduplication id must be answered with the "
        "original's MessageId")
    assert repeat["SequenceNumber"] == original["SequenceNumber"], (
        f"the duplicate's SequenceNumber {repeat['SequenceNumber']!r} must equal the original's "
        f"{original['SequenceNumber']!r}")

    # Release the original at once so it is redelivered; only it may come back.
    sqs.change_message_visibility(QueueUrl=url, ReceiptHandle=first[0]["ReceiptHandle"],
                                  VisibilityTimeout=0)
    latency, again = _latency(lambda: _receive(sqs, url), budget_s=30)
    assert [m["Body"] for m in again] == [f"original-{token}"], (
        f"after release the group must redeliver the original alone, got "
        f"{[m['Body'] for m in again]!r}")
    count = again[0]["Attributes"]["ApproximateReceiveCount"]
    assert count == "2", f"the redelivery must be the original's second receive, count {count!r}"
    got_id = again[0]["Attributes"]["MessageDeduplicationId"]
    assert got_id == dedup, f"redelivered message carries deduplication id {got_id!r}, sent {dedup!r}"
    sqs.delete_message(QueueUrl=url, ReceiptHandle=again[0]["ReceiptHandle"])

    seen = _absent_for(lambda: _receive(sqs, url), latency)
    assert seen == [], (
        f"the duplicate must never be queued behind the original, but the group delivered "
        f"{[m['Body'] for m in seen]!r}")
    # The counts also cover a duplicate held back as delayed or invisible, which no receive returns.
    _converges(lambda: _queue_counts(sqs, url), ("0", "0", "0"), budget_s=45,
               what="visible, in-flight and delayed counts after the original was deleted")

    sqs.send_message(QueueUrl=url, MessageBody=f"fresh-{token}", MessageGroupId="orders",
                     MessageDeduplicationId=f"order-next-{token}")
    _, fresh = _latency(lambda: _receive(sqs, url), budget_s=30)
    assert [m["Body"] for m in fresh] == [f"fresh-{token}"], (
        f"a fresh deduplication id in the same group must be delivered, got "
        f"{[m['Body'] for m in fresh]!r}")
    sqs.delete_message(QueueUrl=url, ReceiptHandle=fresh[0]["ReceiptHandle"])


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
