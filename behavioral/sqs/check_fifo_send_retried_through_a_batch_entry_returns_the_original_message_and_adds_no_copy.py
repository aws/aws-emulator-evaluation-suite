"""fifo-send-retried-through-a-batch-entry-returns-the-original-message-and-adds-no-copy."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fifo-send-retried-through-a-batch-entry-returns-the-original-message-and-adds-no-copy"
GROUP = "fifo-dedup"
SERVICES = ["sqs"]

_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where any failure but the resource's not-found code raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A SendMessage retried within the deduplication interval as a SendMessageBatch entry succeeds
    with the original MessageId and SequenceNumber, and the queue holds no duplicate.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/FIFO-queues-exactly-once-processing.html
    """
    sqs = ctx.client("sqs")
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-fiforetry-") + ".fifo",
        Attributes={"FifoQueue": "true"},
        tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))

    run_id = uuid.uuid4().hex[:8]
    retried_token, fresh_token = f"order-{run_id}", f"invoice-{run_id}"
    original_body, retry_body, fresh_body = "order placed", "order placed (retry)", "invoice issued"

    first = sqs.send_message(
        QueueUrl=url, MessageBody=original_body, MessageGroupId="ledger",
        MessageDeduplicationId=retried_token,
    )
    assert _UUID.fullmatch(first["MessageId"]), (
        f"the original send's MessageId {first['MessageId']!r} is not a UUID"
    )
    assert first["SequenceNumber"].isdigit(), (
        f"the original send's SequenceNumber {first['SequenceNumber']!r} is not a digit string"
    )
    out = sqs.send_message_batch(
        QueueUrl=url,
        Entries=[
            {"Id": "retry", "MessageBody": retry_body, "MessageGroupId": "ledger",
             "MessageDeduplicationId": retried_token},
            {"Id": "fresh", "MessageBody": fresh_body, "MessageGroupId": "ledger",
             "MessageDeduplicationId": fresh_token},
        ],
    )
    assert not out.get("Failed"), f"the batch reported failed entries: {out.get('Failed')!r}"
    ok = {e["Id"]: e for e in out.get("Successful", [])}
    assert set(ok) == {"retry", "fresh"}, f"successful entry ids were {sorted(ok)!r}"
    assert ok["retry"]["MessageId"] == first["MessageId"], (
        "the retried entry's MessageId differs from the original send's"
    )
    assert ok["retry"]["SequenceNumber"] == first["SequenceNumber"], (
        f"the retried entry's SequenceNumber {ok['retry']['SequenceNumber']!r} differs from the "
        f"original {first['SequenceNumber']!r}"
    )
    assert ok["fresh"]["MessageId"] != first["MessageId"], (
        "the entry with a new deduplication id reused the original MessageId"
    )
    assert int(ok["fresh"]["SequenceNumber"]) > int(first["SequenceNumber"]), (
        f"the new entry's SequenceNumber {ok['fresh']['SequenceNumber']!r} is not after the "
        f"original {first['SequenceNumber']!r}"
    )

    bodies: list[str] = []
    ids: list[str] = []
    deadline = time.monotonic() + 60
    while len(bodies) < 2 and time.monotonic() < deadline:
        for m in sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5
        ).get("Messages", []):
            bodies.append(m["Body"])
            ids.append(m["MessageId"])
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    # A long poll after the two deliveries would surface a third, duplicate copy.
    extra = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5)
    bodies.extend(m["Body"] for m in extra.get("Messages", []))
    assert bodies == [original_body, fresh_body], (
        f"the group delivered {bodies!r}, expected exactly [{original_body!r}, {fresh_body!r}]"
    )
    assert ids[0] == first["MessageId"], "the delivered first message is not the original send"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
