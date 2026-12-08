"""fifo-batch-retry-of-an-already-sent-dedup-id-enqueues-no-duplicate."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fifo-batch-retry-of-an-already-sent-dedup-id-enqueues-no-duplicate"
GROUP = "fifo"
SERVICES = ["sqs"]

_MISSING = "AWS.SimpleQueueService.NonExistentQueue"


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _remaining(ctx, cap_s: float) -> float:
    """Seconds a wait may take: ``cap_s``, or less when the runner has less time left."""
    left = ctx.time_left()
    return max(1.0, min(cap_s, cap_s if left is None else left - 5.0))


@tags("axis:negative-delivery", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A SendMessage retried inside the 5-minute deduplication interval as a SendMessageBatch entry
    succeeds without enqueuing a second copy; a fresh entry in the same batch is delivered after it.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/FIFO-queues-exactly-once-processing.html
    """
    sqs = ctx.client("sqs")
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-behav-fretry-") + ".fifo",
        Attributes={"FifoQueue": "true"},
        tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), _MISSING))

    run_id = uuid.uuid4().hex[:10]
    group = f"orders-{run_id}"
    original_body, fresh_body = f"order-{run_id}", f"invoice-{run_id}"
    original = sqs.send_message(
        QueueUrl=url,
        MessageBody=original_body,
        MessageGroupId=group,
        MessageDeduplicationId=f"order-{run_id}",
    )

    batch = sqs.send_message_batch(
        QueueUrl=url,
        Entries=[
            {
                "Id": "retry",
                "MessageBody": original_body,
                "MessageGroupId": group,
                "MessageDeduplicationId": f"order-{run_id}",
            },
            {
                "Id": "fresh",
                "MessageBody": fresh_body,
                "MessageGroupId": group,
                "MessageDeduplicationId": f"invoice-{run_id}",
            },
        ],
    )
    assert not batch.get("Failed"), f"the batch refused entries: {batch.get('Failed')!r}"
    ok = {e["Id"]: e for e in batch["Successful"]}
    assert sorted(ok) == ["fresh", "retry"], f"successful batch entries were {sorted(ok)!r}"
    assert ok["retry"]["MessageId"] == original["MessageId"], (
        "the retried entry must answer with the MessageId of the send it repeats; "
        f"got a different id of length {len(ok['retry']['MessageId'])}"
    )
    assert ok["fresh"]["MessageId"] != original["MessageId"], (
        "the fresh entry answered with the original send's MessageId"
    )
    assert int(ok["fresh"]["SequenceNumber"]) > int(original["SequenceNumber"]), (
        f"fresh entry sequence {ok['fresh']['SequenceNumber']!r} does not follow the original's "
        f"{original['SequenceNumber']!r}"
    )

    # The group delivers in sequence order, so any copy of the retry would arrive before the
    # fresh message: draining up to the fresh message proves the copy absent.
    delivered: list[tuple[str, str]] = []
    deadline = time.monotonic() + _remaining(ctx, 45)
    while fresh_body not in [b for b, _i in delivered] and time.monotonic() < deadline:
        msgs = sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2
        ).get("Messages", [])
        for m in msgs:
            delivered.append((m["Body"], m["MessageId"]))
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    bodies = [b for b, _i in delivered]
    assert bodies == [original_body, fresh_body], (
        f"the group delivered {bodies!r}; expected the original once, then the fresh message"
    )
    assert [i for _b, i in delivered] == [original["MessageId"], ok["fresh"]["MessageId"]], (
        "delivered messages do not carry the MessageIds their sends returned"
    )

    want = {"ApproximateNumberOfMessages": "0", "ApproximateNumberOfMessagesNotVisible": "0"}
    counts: dict = {}
    deadline = time.monotonic() + _remaining(ctx, 60)
    while time.monotonic() < deadline:
        counts = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=sorted(want))["Attributes"]
        if counts == want:
            break
        time.sleep(2)
    assert counts == want, f"queue counters after the drain were {counts!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
