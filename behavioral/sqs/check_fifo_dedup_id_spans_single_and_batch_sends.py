"""fifo-dedup-id-spans-single-and-batch-sends."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fifo-dedup-id-spans-single-and-batch-sends"
GROUP = "fifo-dedup"
SERVICES = ["sqs"]

_GROUP_ID = "orders-eu"
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _assert_ids_shaped(label: str, sent: dict) -> None:
    """A FIFO send answers with a UUID MessageId and a digit-string SequenceNumber."""
    assert _UUID.fullmatch(sent["MessageId"]), (
        f"{label} MessageId must be a lowercase UUID, got {sent['MessageId']!r}"
    )
    assert sent["SequenceNumber"].isdigit(), (
        f"{label} SequenceNumber must be a digit string, got {sent['SequenceNumber']!r}"
    )


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _take(sqs, url: str) -> list[dict]:
    """One receive of up to ten messages, each deleted once read."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2).get(
        "Messages", []
    )
    for m in got:
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return got


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A FIFO deduplication id is one space across SendMessage and SendMessageBatch: a batch entry
    reusing a single send's id, and a single send reusing a batch entry's id, return the first id.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/FIFO-queues-exactly-once-processing.html
    """
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-behav-fifospan-") + ".fifo"
    url = sqs.create_queue(
        QueueName=name, Attributes={"FifoQueue": "true"}, tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))

    single = sqs.send_message(QueueUrl=url, MessageBody="placed-by-single",
                              MessageGroupId=_GROUP_ID, MessageDeduplicationId="token-alpha")
    _assert_ids_shaped("the single send's", single)

    batch = sqs.send_message_batch(QueueUrl=url, Entries=[
        {"Id": "reuse", "MessageBody": "batch-copy-of-alpha", "MessageGroupId": _GROUP_ID,
         "MessageDeduplicationId": "token-alpha"},
        {"Id": "fresh", "MessageBody": "placed-by-batch", "MessageGroupId": _GROUP_ID,
         "MessageDeduplicationId": "token-beta"},
    ])
    failed = batch.get("Failed", [])
    assert failed == [], f"no entry of the batch may fail; Failed was {failed!r}"
    by_id = {e["Id"]: e for e in batch["Successful"]}
    assert sorted(by_id) == ["fresh", "reuse"], (
        f"both entries must be reported Successful; got ids {sorted(by_id)!r}"
    )
    for entry_id, entry in sorted(by_id.items()):
        _assert_ids_shaped(f"batch entry {entry_id!r}", entry)
    assert by_id["fresh"]["SequenceNumber"] != single["SequenceNumber"], (
        "the entry with a new deduplication id must take a new SequenceNumber"
    )
    assert by_id["reuse"]["MessageId"] == single["MessageId"], (
        f"the entry reusing the single send's deduplication id must answer with its MessageId "
        f"{single['MessageId']!r}, got {by_id['reuse']['MessageId']!r}"
    )
    assert by_id["reuse"]["SequenceNumber"] == single["SequenceNumber"], (
        f"the reusing entry must answer with the single send's SequenceNumber "
        f"{single['SequenceNumber']!r}, got {by_id['reuse']['SequenceNumber']!r}"
    )
    assert by_id["fresh"]["MessageId"] != single["MessageId"], (
        "the entry with a new deduplication id must be a new message, but it reused the first id"
    )

    again = sqs.send_message(QueueUrl=url, MessageBody="single-copy-of-beta",
                             MessageGroupId=_GROUP_ID, MessageDeduplicationId="token-beta")
    assert again["MessageId"] == by_id["fresh"]["MessageId"], (
        f"a single send reusing the batch entry's deduplication id must answer with its MessageId "
        f"{by_id['fresh']['MessageId']!r}, got {again['MessageId']!r}"
    )

    started = time.monotonic()
    latency = None
    delivered: list[str] = []
    deadline = started + 60
    while len(delivered) < 2 and time.monotonic() < deadline:
        got = _take(sqs, url)
        if got and latency is None:
            latency = time.monotonic() - started
        delivered.extend(m["Body"] for m in got)
    assert delivered == ["placed-by-single", "placed-by-batch"], (
        f"the group must deliver only the first copy of each deduplication id, in order; "
        f"got {delivered!r}"
    )

    window = max(10.0, 3 * (latency or 0.0))
    late: list[str] = []
    hold_until = time.monotonic() + window
    while time.monotonic() < hold_until:
        late.extend(m["Body"] for m in _take(sqs, url))
    assert late == [], f"a deduplicated copy was delivered later: {late!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
