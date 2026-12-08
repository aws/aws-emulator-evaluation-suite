"""fifo-producer-retry-with-same-dedup-id-keeps-group-order."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fifo-producer-retry-with-same-dedup-id-keeps-group-order"
GROUP = "fifo-retry"
SERVICES = ["sqs"]

_GROUP_ID = "ledger-7"
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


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
    got = sqs.receive_message(
        QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2,
        MessageSystemAttributeNames=["SequenceNumber"],
    ).get("Messages", [])
    for m in got:
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return got


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A FIFO producer that re-sends an earlier message with its deduplication id, after later
    messages of the group were sent, gets the original id back and leaves the group's order intact.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/FIFO-queues-understanding-logic.html
    """
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-behav-fiforetry-") + ".fifo"
    url = sqs.create_queue(
        QueueName=name, Attributes={"FifoQueue": "true"}, tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))

    def send(body: str, dedup: str) -> dict:
        return sqs.send_message(QueueUrl=url, MessageBody=body, MessageGroupId=_GROUP_ID,
                                MessageDeduplicationId=dedup)

    first = send("entry-1", "dedup-entry-1")
    second = send("entry-2", "dedup-entry-2")
    retried = send("entry-1", "dedup-entry-1")
    third = send("entry-3", "dedup-entry-3")

    for label, sent in (("first", first), ("second", second), ("third", third)):
        assert _UUID.fullmatch(sent["MessageId"]), (
            f"the {label} send's MessageId must be a lowercase UUID, got {sent['MessageId']!r}"
        )
        assert sent["SequenceNumber"].isdigit(), (
            f"the {label} send's SequenceNumber must be a digit string, "
            f"got {sent['SequenceNumber']!r}"
        )
    sent_ids = {first["MessageId"], second["MessageId"], third["MessageId"]}
    assert len(sent_ids) == 3, "three distinct sends must answer with three distinct MessageIds"

    assert retried["MessageId"] == first["MessageId"], (
        f"the retried send must answer with the original MessageId {first['MessageId']!r}, "
        f"got {retried['MessageId']!r}"
    )
    assert retried["SequenceNumber"] == first["SequenceNumber"], (
        f"the retried send must answer with the original SequenceNumber "
        f"{first['SequenceNumber']!r}, got {retried['SequenceNumber']!r}"
    )
    sequence = [int(r["SequenceNumber"]) for r in (first, second, third)]
    assert sequence == sorted(sequence) and len(set(sequence)) == 3, (
        f"distinct sends of one group must take increasing sequence numbers, got {sequence!r}"
    )

    started = time.monotonic()
    delivered: list[dict] = []
    deadline = started + 60
    latency = None
    while len(delivered) < 3 and time.monotonic() < deadline:
        batch = _take(sqs, url)
        if batch and latency is None:
            latency = time.monotonic() - started
        delivered.extend(batch)
    bodies = [m["Body"] for m in delivered]
    assert bodies == ["entry-1", "entry-2", "entry-3"], (
        f"the group must deliver each distinct message once, in send order; got {bodies!r}"
    )
    ids = [m["MessageId"] for m in delivered]
    expected_ids = [first["MessageId"], second["MessageId"], third["MessageId"]]
    assert ids == expected_ids, f"delivered MessageIds {ids!r}, expected {expected_ids!r}"
    seqs = [m.get("Attributes", {}).get("SequenceNumber") for m in delivered]
    expected_seqs = [first["SequenceNumber"], second["SequenceNumber"], third["SequenceNumber"]]
    assert seqs == expected_seqs, (
        f"each delivered message must carry the SequenceNumber its send returned; "
        f"got {seqs!r}, expected {expected_seqs!r}"
    )

    # A duplicate created by the retry would surface after the three; hold the queue empty for a
    # window derived from how long the first delivery took.
    window = max(10.0, 3 * (latency or 0.0))
    late: list[str] = []
    hold_until = time.monotonic() + window
    while time.monotonic() < hold_until:
        late.extend(m["Body"] for m in _take(sqs, url))
    assert late == [], f"the retry must not enqueue a second copy; later receives gave {late!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
