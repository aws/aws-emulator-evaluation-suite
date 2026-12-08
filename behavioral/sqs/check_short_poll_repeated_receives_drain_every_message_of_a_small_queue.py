"""short-poll-repeated-receives-drain-every-message-of-a-small-queue."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "short-poll-repeated-receives-drain-every-message-of-a-small-queue"
GROUP = "polling"
SERVICES = ["sqs"]

_COUNT = 15
_HIDE_S = 600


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


def _counts(sqs, url: str) -> tuple[int, int]:
    attrs = sqs.get_queue_attributes(
        QueueUrl=url,
        AttributeNames=["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"],
    )["Attributes"]
    return (int(attrs["ApproximateNumberOfMessages"]),
            int(attrs["ApproximateNumberOfMessagesNotVisible"]))


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """On a queue of fewer than 1,000 messages, repeated short-poll receives return every message
    sent, each response holding at most MaxNumberOfMessages, and leave all of them in flight.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-short-and-long-polling.html
    """
    sqs = ctx.client("sqs")
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-shortdrain-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))

    run_id = uuid.uuid4().hex[:10]
    sent = {f"drain-{run_id}-{i:02d}" for i in range(_COUNT)}
    ordered = sorted(sent)
    for chunk in (ordered[:10], ordered[10:]):
        out = sqs.send_message_batch(
            QueueUrl=url,
            Entries=[{"Id": f"m{i}", "MessageBody": b} for i, b in enumerate(chunk)],
        )
        assert not out.get("Failed"), f"a send entry failed: {out.get('Failed')!r}"

    seen: dict[str, str] = {}
    handles: dict[str, str] = {}
    for calls in range(1, 41):
        msgs = sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=0, VisibilityTimeout=_HIDE_S
        ).get("Messages", [])
        assert len(msgs) <= 10, f"a short poll asked for 10 returned {len(msgs)} messages"
        for m in msgs:
            seen[m["MessageId"]] = m["Body"]
            handles[m["MessageId"]] = m["ReceiptHandle"]
        if set(seen.values()) == sent:
            break
        time.sleep(0.5)

    got = set(seen.values())
    assert got == sent, (
        f"{calls} short polls returned {len(got)} of {_COUNT} bodies; "
        f"missing {sorted(sent - got)!r}, unexpected {sorted(got - sent)!r}"
    )

    deadline = time.monotonic() + 90
    while True:
        counts = _counts(sqs, url)
        if counts == (0, _COUNT) or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert counts == (0, _COUNT), (
        f"after the drain (visible, in flight) settled at {counts!r}, expected (0, {_COUNT})"
    )

    leftover = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=0)
    assert not leftover.get("Messages"), (
        f"a short poll with every message in flight returned "
        f"{[m['Body'] for m in leftover['Messages']]!r}"
    )

    ids = list(handles)
    for start in range(0, len(ids), 10):
        out = sqs.delete_message_batch(
            QueueUrl=url,
            Entries=[{"Id": f"d{i}", "ReceiptHandle": handles[mid]}
                     for i, mid in enumerate(ids[start:start + 10])],
        )
        assert not out.get("Failed"), f"a delete entry failed: {out.get('Failed')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
