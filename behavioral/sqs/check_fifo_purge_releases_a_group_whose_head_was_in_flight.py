"""fifo-purge-releases-a-group-whose-head-was-in-flight."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fifo-purge-releases-a-group-whose-head-was-in-flight"
GROUP = "purge"
SERVICES = ["sqs"]

_GONE = "AWS.SimpleQueueService.NonExistentQueue"
_HOLD_S = 900
_PURGE_S = 60


def _teardown(undo, *not_found: str):
    """A cleanup that raises unless the delete succeeds or answers one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _left(ctx, cap: float) -> float:
    """Seconds a wait may take: ``cap``, held under the check's remaining budget."""
    left = ctx.time_left()
    return cap if left is None else max(5.0, min(cap, left - 30.0))


def _collect(ctx, sqs, url, want: set, budget_s: float) -> dict:
    """Receive (and delete) until every body in ``want`` arrived; raise naming what is missing."""
    seen: dict = {}
    deadline = time.monotonic() + _left(ctx, budget_s)
    while not want <= set(seen):
        for m in sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5,
            MessageSystemAttributeNames=["MessageGroupId"],
        ).get("Messages", []):
            seen[m["Body"]] = m["Attributes"]["MessageGroupId"]
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
        if time.monotonic() > deadline:
            raise AssertionError(
                f"after {budget_s:.0f}s received {sorted(seen)!r}; still missing {sorted(want - set(seen))!r}"
            )
    return seen


# timing:real-time — cooldown: 60 s https://docs.aws.amazon.com/AWSSimpleQueueService/latest/APIReference/API_PurgeQueue.html
@tags("axis:happy-path", "cap:c4", "concern:data-plane", "dp:api", "plane:data", "timing:real-time")
def run(ctx) -> None:
    """PurgeQueue on a FIFO queue discards a group's in-flight head, so a message sent to that
    group after the purge is delivered at once instead of waiting out the head's visibility timeout.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/APIReference/API_PurgeQueue.html
    """
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-fifopurge-") + ".fifo"
    url = sqs.create_queue(
        QueueName=name,
        Attributes={
            "FifoQueue": "true",
            "ContentBasedDeduplication": "true",
            "VisibilityTimeout": str(_HOLD_S),
        },
        tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), _GONE))
    assert url.endswith(f"/{ctx.account}/{name}"), "the queue URL does not end with the account and name"

    held = "group head held in flight"
    queued = "queued behind the head"
    sqs.send_message(QueueUrl=url, MessageBody=held, MessageGroupId="held")
    sqs.send_message(QueueUrl=url, MessageBody=queued, MessageGroupId="held")
    taken: list = []
    for _ in range(3):  # a long poll may rarely answer empty while the message is there
        taken = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=1, WaitTimeSeconds=10).get(
            "Messages", []
        )
        if taken:
            break
    assert [m["Body"] for m in taken] == [held], f"the first receive gave {[m['Body'] for m in taken]!r}"

    # While the head is in flight its group yields nothing more.
    blocked = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2).get(
        "Messages", []
    )
    assert blocked == [], f"the held group yielded {[m['Body'] for m in blocked]!r} behind an in-flight head"

    sqs.purge_queue(QueueUrl=url)
    # A message sent while the purge runs may still be deleted by it.
    time.sleep(_PURGE_S)

    after_same = "sent to the purged group"
    after_other = "sent to another group"
    sqs.send_message(QueueUrl=url, MessageBody=after_same, MessageGroupId="held")
    sqs.send_message(QueueUrl=url, MessageBody=after_other, MessageGroupId="other")
    seen = _collect(ctx, sqs, url, {after_same, after_other}, 60.0)
    assert seen == {after_same: "held", after_other: "other"}, (
        f"after the purge the queue delivered {seen!r}; the purged head and the message queued "
        f"behind it must never arrive"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
