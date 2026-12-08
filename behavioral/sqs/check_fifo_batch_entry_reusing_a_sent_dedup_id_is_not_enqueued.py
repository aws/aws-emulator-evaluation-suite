"""fifo-batch-entry-reusing-a-sent-dedup-id-is-not-enqueued."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fifo-batch-entry-reusing-a-sent-dedup-id-is-not-enqueued"
GROUP = "fifo-deduplication"
SERVICES = ["sqs"]

_GONE = "AWS.SimpleQueueService.NonExistentQueue"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises unless the error is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _consume_in_order(sqs, url: str, want: int, budget_s: float = 60.0) -> list[str]:
    """Bodies of one FIFO group in delivery order, deleting each before asking for the next."""
    bodies: list[str] = []
    deadline = time.monotonic() + budget_s
    while len(bodies) < want and time.monotonic() < deadline:
        for msg in sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2
        ).get("Messages", []):
            bodies.append(msg["Body"])
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return bodies


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """SendMessage and SendMessageBatch share one FIFO dedup space: a batch entry reusing an id a
    single send already claimed succeeds with that send's MessageId and is never delivered.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/APIReference/API_SendMessageBatchRequestEntry.html
    """
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-fifo-xop-") + ".fifo"
    url = sqs.create_queue(
        QueueName=name, Attributes={"FifoQueue": "true"}, tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), _GONE))

    single = sqs.send_message(
        QueueUrl=url, MessageBody="ledger entry one", MessageGroupId="ledger",
        MessageDeduplicationId="entry-1",
    )

    batch = sqs.send_message_batch(QueueUrl=url, Entries=[
        {"Id": "replay", "MessageBody": "ledger entry one, resent", "MessageGroupId": "ledger",
         "MessageDeduplicationId": "entry-1"},
        {"Id": "fresh", "MessageBody": "ledger entry two", "MessageGroupId": "ledger",
         "MessageDeduplicationId": "entry-2"},
    ])
    assert batch.get("Failed", []) == [], f"batch reported failures {batch.get('Failed')!r}"
    ok = {e["Id"]: e for e in batch["Successful"]}
    assert sorted(ok) == ["fresh", "replay"], f"Successful ids {sorted(ok)!r}, expected both"

    assert ok["replay"]["MessageId"] == single["MessageId"], (
        f"replayed batch entry got MessageId {ok['replay']['MessageId']!r}, expected the single "
        f"send's {single['MessageId']!r}"
    )
    assert ok["replay"]["SequenceNumber"] == single["SequenceNumber"], (
        f"replayed batch entry got SequenceNumber {ok['replay']['SequenceNumber']!r}, expected "
        f"{single['SequenceNumber']!r}"
    )
    assert ok["fresh"]["MessageId"] != single["MessageId"], (
        "a batch entry with a new dedup id reused the single send's MessageId"
    )
    assert int(ok["fresh"]["SequenceNumber"]) > int(single["SequenceNumber"]), (
        f"fresh entry SequenceNumber {ok['fresh']['SequenceNumber']!r} is not after "
        f"{single['SequenceNumber']!r}"
    )

    bodies = _consume_in_order(sqs, url, 2)
    assert bodies == ["ledger entry one", "ledger entry two"], (
        f"delivered {bodies!r}, expected the single send's body then the fresh entry's"
    )
    tail = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5)
    assert tail.get("Messages", []) == [], (
        f"after both deliveries a long poll returned {tail.get('Messages')!r}; the replayed batch "
        "entry must not be enqueued"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
