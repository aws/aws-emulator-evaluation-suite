"""fifo-redrive-into-its-source-within-the-deduplication-window-delivers-fresh-copies."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fifo-redrive-into-its-source-within-the-deduplication-window-delivers-fresh-copies"
GROUP = "dead-letter-redrive"
SERVICES = ["sqs"]

_QUEUE_GONE = "AWS.SimpleQueueService.NonExistentQueue"
_GROUP_ID = "ledger-7"
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the queue's own not-found code means it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_budget(ctx, cap_s: float) -> float:
    """``cap_s``, or what the runner has left less a margin for cleanup."""
    left = ctx.time_left()
    left = 900.0 if left is None else left
    return max(5.0, min(cap_s, left - 60))


def _fifo_queue(ctx, sqs, name: str, extra: dict) -> tuple[str, str]:
    url = sqs.create_queue(
        QueueName=name, Attributes={"FifoQueue": "true", **extra}, tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), _QUEUE_GONE))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    return url, arn


def _visible(sqs, url: str) -> int:
    attrs = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["ApproximateNumberOfMessages"])
    return int(attrs["Attributes"]["ApproximateNumberOfMessages"])


def _dead_letter_all(ctx, sqs, src_url: str, dlq_url: str, n: int) -> None:
    """Receive the group with zero visibility until all ``n`` messages sit in the DLQ."""
    deadline = time.monotonic() + _wait_budget(ctx, 90)
    for _ in range(10):
        if _visible(sqs, dlq_url) >= n:
            return
        sqs.receive_message(QueueUrl=src_url, MaxNumberOfMessages=10, VisibilityTimeout=0, WaitTimeSeconds=1)
        if time.monotonic() > deadline:
            break
        time.sleep(1)
    raise AssertionError(f"the DLQ shows {_visible(sqs, dlq_url)} message(s), expected {n} dead-lettered")


def _task_status(ctx, sqs, dlq_arn: str) -> str:
    """Poll the DLQ's newest move task until it reaches a terminal status."""
    deadline = time.monotonic() + _wait_budget(ctx, 180)
    while True:
        results = sqs.list_message_move_tasks(SourceArn=dlq_arn).get("Results", [])
        status = results[0]["Status"] if results else None
        if status in ("COMPLETED", "FAILED", "CANCELLED") or time.monotonic() > deadline:
            return status
        time.sleep(2)


def _take(ctx, sqs, url: str, n: int) -> list:
    """Receive up to ``n`` messages with every system attribute, hiding each for a minute."""
    taken: list = []
    deadline = time.monotonic() + _wait_budget(ctx, 90)
    while len(taken) < n and time.monotonic() < deadline:
        taken += sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, VisibilityTimeout=60, WaitTimeSeconds=2,
            MessageSystemAttributeNames=["All"],
        ).get("Messages", [])
    return taken


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A FIFO DLQ redriven into its source inside the deduplication interval delivers each message as
    a fresh copy in its group, deduplicated by its original MessageId, while the producer's own
    deduplication id still suppresses a resend.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-configure-dead-letter-queue-redrive.html
    """
    sqs = ctx.client("sqs")
    stem = ctx.unique_name("sim2real-fifo-redrive-")
    dlq_url, dlq_arn = _fifo_queue(ctx, sqs, stem + "-dl.fifo", {})
    src_url, _ = _fifo_queue(
        ctx, sqs, stem + "-src.fifo",
        {"RedrivePolicy": json.dumps({"deadLetterTargetArn": dlq_arn, "maxReceiveCount": 1})},
    )

    originals = {}
    for body, dedup in (("entry-alpha", "dedup-alpha"), ("entry-beta", "dedup-beta")):
        sent = sqs.send_message(
            QueueUrl=src_url, MessageBody=body, MessageGroupId=_GROUP_ID, MessageDeduplicationId=dedup
        )
        assert _UUID.fullmatch(sent.get("MessageId") or ""), (
            f"the send of {body!r} answered a MessageId that is not a UUID"
        )
        originals[body] = sent["MessageId"]

    _dead_letter_all(ctx, sqs, src_url, dlq_url, len(originals))
    sqs.start_message_move_task(SourceArn=dlq_arn)
    status = _task_status(ctx, sqs, dlq_arn)
    assert status == "COMPLETED", f"the move task settled on {status!r}, expected COMPLETED"

    back = _take(ctx, sqs, src_url, len(originals))
    assert sorted(m["Body"] for m in back) == sorted(originals), (
        f"the source received {sorted(m['Body'] for m in back)!r} after the redrive, "
        f"expected {sorted(originals)!r}: the producer's deduplication ids must not drop redriven copies"
    )
    for m in back:
        attrs = m["Attributes"]
        assert m["MessageId"] not in originals.values(), (
            f"{m['Body']!r} came back with its original MessageId; a redriven message is a new message"
        )
        assert attrs.get("MessageGroupId") == _GROUP_ID, (
            f"{m['Body']!r} came back in group {attrs.get('MessageGroupId')!r}, expected {_GROUP_ID!r}"
        )
        assert attrs.get("MessageDeduplicationId") == originals[m["Body"]], (
            f"{m['Body']!r} carries a deduplication id that is "
            f"{'absent' if attrs.get('MessageDeduplicationId') is None else 'not its original MessageId'}"
        )
        assert attrs.get("ApproximateReceiveCount") == "1", (
            f"{m['Body']!r} came back with ApproximateReceiveCount {attrs.get('ApproximateReceiveCount')!r}"
        )
    for m in back:
        sqs.delete_message(QueueUrl=src_url, ReceiptHandle=m["ReceiptHandle"])

    resent = sqs.send_message(
        QueueUrl=src_url, MessageBody="entry-alpha", MessageGroupId=_GROUP_ID,
        MessageDeduplicationId="dedup-alpha",
    )
    assert resent["MessageId"] == originals["entry-alpha"], (
        "a resend under the producer's live deduplication id was answered with a new MessageId, "
        "not the original send's"
    )
    late = sqs.receive_message(QueueUrl=src_url, MaxNumberOfMessages=10, WaitTimeSeconds=5).get("Messages", [])
    assert late == [], f"the deduplicated resend was enqueued anyway: {[m['Body'] for m in late]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
