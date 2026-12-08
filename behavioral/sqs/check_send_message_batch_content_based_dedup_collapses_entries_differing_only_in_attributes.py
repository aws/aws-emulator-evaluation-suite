"""send-message-batch-content-based-dedup-collapses-entries-differing-only-in-attributes."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "send-message-batch-content-based-dedup-collapses-entries-differing-only-in-attributes"
GROUP = "fifo"
SERVICES = ["sqs"]

_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_TRACE = "Root=1-67a2b3c4-0123456789abcdef01234567;Parent=0a1b2c3d4e5f6071;Sampled=0"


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


def _drain(sqs, url, *, budget_s: float) -> list:
    """Receive and delete until three consecutive empty polls; returns every message seen."""
    seen: list = []
    empty = 0
    deadline = time.monotonic() + budget_s
    while empty < 3:
        if time.monotonic() > deadline:
            raise AssertionError(f"queue did not drain within {budget_s}s; saw {len(seen)} message(s)")
        got = sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1,
            MessageAttributeNames=["All"], MessageSystemAttributeNames=["All"],
        ).get("Messages", [])
        empty = 0 if got else empty + 1
        for m in got:
            seen.append(m)
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return seen


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """In one SendMessageBatch to a content-based FIFO queue, an entry repeating an earlier entry's
    body is a duplicate even though its message and system attributes differ; the first entry's
    attributes are what the queue delivers, and an entry with another body is kept.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/FIFO-queues-exactly-once-processing.html
    """
    sqs = ctx.client("sqs")
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-cbdbatch-") + ".fifo",
        Attributes={"FifoQueue": "true", "ContentBasedDeduplication": "true"},
        tags={"sim2real": "cbd-batch-attributes"},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))

    token = uuid.uuid4().hex[:10]
    shared = f"payload-shared-{token}"
    other = f"payload-other-{token}"
    resp = sqs.send_message_batch(QueueUrl=url, Entries=[
        {"Id": "first", "MessageBody": shared, "MessageGroupId": "lane",
         "MessageAttributes": {"Origin": {"DataType": "String", "StringValue": "alpha"}}},
        {"Id": "repeat", "MessageBody": shared, "MessageGroupId": "lane",
         "MessageAttributes": {"Origin": {"DataType": "String", "StringValue": "beta"},
                               "Weight": {"DataType": "Number", "StringValue": "7"}},
         "MessageSystemAttributes": {"AWSTraceHeader": {"DataType": "String",
                                                        "StringValue": _TRACE}}},
        {"Id": "distinct", "MessageBody": other, "MessageGroupId": "lane"},
    ])
    failed = resp.get("Failed", [])
    assert failed == [], f"every entry is valid, so none may fail; Failed was {failed!r}"
    ok = {e["Id"]: e for e in resp["Successful"]}
    assert set(ok) == {"first", "repeat", "distinct"}, (
        f"Successful must list all three entry ids, got {sorted(ok)!r}")
    for entry_id, entry in ok.items():
        assert _UUID.fullmatch(entry["MessageId"]), (
            f"entry {entry_id!r} MessageId is not UUID-shaped: {entry['MessageId']!r}")
    assert ok["first"]["MD5OfMessageAttributes"] != ok["repeat"]["MD5OfMessageAttributes"], (
        "the two same-body entries must carry different attribute digests for the claim to hold")
    assert ok["repeat"]["MessageId"] == ok["first"]["MessageId"], (
        "the same-body entry must be answered with the first entry's MessageId as a duplicate; "
        "got two different ids")
    assert ok["distinct"]["MessageId"] != ok["first"]["MessageId"], (
        "the entry with a different body must get its own MessageId")

    msgs = _drain(sqs, url, budget_s=60)
    bodies = [m["Body"] for m in msgs]
    assert bodies == [shared, other], (
        f"the queue must deliver the shared body once, then the other body; got {bodies!r}")
    head = msgs[0]
    origin = head.get("MessageAttributes", {}).get("Origin", {}).get("StringValue")
    assert origin == "alpha", f"the delivered copy must keep the first entry's attributes, got {origin!r}"
    assert "Weight" not in head.get("MessageAttributes", {}), (
        f"the duplicate's extra attribute leaked into the delivered copy: {head['MessageAttributes']!r}")
    assert "AWSTraceHeader" not in head.get("Attributes", {}), (
        "the duplicate's AWSTraceHeader must not appear on the first entry's delivered copy")
    assert head["MessageId"] == ok["first"]["MessageId"], (
        "the delivered shared-body message must be the one the first entry minted")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
