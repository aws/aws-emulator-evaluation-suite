"""short-poll-repeated-receives-return-every-message."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "short-poll-repeated-receives-return-every-message"
GROUP = "polling"
SERVICES = ["sqs"]

_COUNT = 20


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


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A short-poll receive may answer from a sample of servers, yet repeated short polls reach
    every message: the bodies drained this way are exactly the ones sent, and nothing remains.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-short-and-long-polling.html
    """
    sqs = ctx.client("sqs")
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-shortpoll-"),
        Attributes={"ReceiveMessageWaitTimeSeconds": "0", "VisibilityTimeout": "120"},
        tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist"))

    token = uuid.uuid4().hex[:10]
    sent = {f"{token}-{i:02d}" for i in range(_COUNT)}
    ordered = sorted(sent)
    for base in range(0, _COUNT, 10):
        out = sqs.send_message_batch(
            QueueUrl=url,
            Entries=[{"Id": str(i), "MessageBody": b} for i, b in enumerate(ordered[base:base + 10])],
        )
        assert not out.get("Failed") and len(out["Successful"]) == 10, (
            f"send_message_batch at {base} answered Failed={out.get('Failed')!r}, "
            f"{len(out.get('Successful', []))} successful"
        )

    received: set[str] = set()
    polls = 0
    while received != sent:
        polls += 1
        assert polls <= 60, (
            f"{polls - 1} short polls drained {len(received)} of {_COUNT} messages; "
            f"never returned: {sorted(sent - received)!r}"
        )
        batch = sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=0
        ).get("Messages", [])
        assert len(batch) <= 10, f"a receive capped at 10 returned {len(batch)} messages"
        stray = sorted(m["Body"] for m in batch if m["Body"] not in sent)
        assert stray == [], f"a short poll returned bodies that were never sent: {stray!r}"
        if not batch:
            time.sleep(0.5)
            continue
        received.update(m["Body"] for m in batch)
        out = sqs.delete_message_batch(
            QueueUrl=url,
            Entries=[{"Id": str(i), "ReceiptHandle": m["ReceiptHandle"]} for i, m in enumerate(batch)],
        )
        assert not out.get("Failed"), f"deleting a short-poll batch failed: {out['Failed']!r}"

    assert received == sent, f"drained {sorted(received)!r}, expected {sorted(sent)!r}"
    # A long poll queries every server, so an empty answer here means nothing was left behind.
    rest = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2)
    assert rest.get("Messages", []) == [], (
        f"a long poll after the drain returned {[m['Body'] for m in rest['Messages']]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
