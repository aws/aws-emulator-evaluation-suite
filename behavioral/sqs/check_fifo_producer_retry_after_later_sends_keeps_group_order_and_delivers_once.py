"""fifo-producer-retry-after-later-sends-keeps-group-order-and-delivers-once."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fifo-producer-retry-after-later-sends-keeps-group-order-and-delivers-once"
GROUP = "fifo"
SERVICES = ["sqs"]

_GONE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on any failure but the resource's not-found."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _consume_all(sqs, url: str, *, budget_s: float = 60.0) -> list:
    """Receive and delete until two consecutive long polls come back empty; receive order kept."""
    got: list = []
    quiet = 0
    deadline = time.monotonic() + budget_s
    while quiet < 2:
        if time.monotonic() > deadline:
            raise AssertionError(f"queue kept yielding for {budget_s}s; {len(got)} message(s) so far")
        batch = sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2,
            MessageSystemAttributeNames=["MessageDeduplicationId", "SequenceNumber"],
        ).get("Messages", [])
        if not batch:
            quiet += 1
            continue
        quiet = 0
        for msg in batch:
            got.append(msg)
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return got


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A FIFO producer that retries an acknowledged send after later sends to the same group gets
    the original MessageId and SequenceNumber back, and the group still delivers each message
    once, in first-send order.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/FIFO-queues-understanding-logic.html
    """
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-fiforetry-") + ".fifo"
    url = sqs.create_queue(
        QueueName=name, Attributes={"FifoQueue": "true"}, tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), *_GONE))

    group = "orders"
    bodies = [f"step-{i}-{name}" for i in range(3)]
    dedups = [f"op-{i}" for i in range(3)]

    def send(i: int) -> dict:
        return sqs.send_message(QueueUrl=url, MessageBody=bodies[i], MessageGroupId=group,
                                MessageDeduplicationId=dedups[i])

    first = send(0)
    second = send(1)
    retried = send(0)
    third = send(2)

    assert retried["MessageId"] == first["MessageId"], (
        f"retry of the first send returned MessageId {retried['MessageId']!r}, "
        f"expected the original {first['MessageId']!r}"
    )
    assert retried["SequenceNumber"] == first["SequenceNumber"], (
        f"retry of the first send returned SequenceNumber {retried['SequenceNumber']!r}, "
        f"expected the original {first['SequenceNumber']!r}"
    )
    seqs = [int(r["SequenceNumber"]) for r in (first, second, third)]
    assert seqs == sorted(seqs) and len(set(seqs)) == 3, (
        f"sequence numbers of the three distinct sends are not strictly increasing: {seqs!r}"
    )

    delivered = _consume_all(sqs, url)
    assert [m["Body"] for m in delivered] == bodies, (
        f"group delivered bodies {[m['Body'] for m in delivered]!r}, expected {bodies!r}"
    )
    want_ids = [first["MessageId"], second["MessageId"], third["MessageId"]]
    assert [m["MessageId"] for m in delivered] == want_ids, (
        f"delivered {len(delivered)} message(s) whose ids do not match the three sends in order"
    )
    got_dedups = [m["Attributes"]["MessageDeduplicationId"] for m in delivered]
    assert got_dedups == dedups, f"delivered dedup ids {got_dedups!r}, expected {dedups!r}"
    got_seqs = [int(m["Attributes"]["SequenceNumber"]) for m in delivered]
    assert got_seqs == seqs, f"delivered sequence numbers {got_seqs!r}, expected {seqs!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
