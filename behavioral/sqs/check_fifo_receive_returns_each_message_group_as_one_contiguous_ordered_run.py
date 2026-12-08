"""fifo-receive-returns-each-message-group-as-one-contiguous-ordered-run."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fifo-receive-returns-each-message-group-as-one-contiguous-ordered-run"
GROUP = "fifo-groups"
SERVICES = ["sqs"]

_GROUPS = ("north", "south", "east")
_PER_GROUP = 3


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


def _runs(groups: list[str]) -> list[str]:
    """The group of each maximal run of equal neighbours, in batch order."""
    out: list[str] = []
    for g in groups:
        if not out or out[-1] != g:
            out.append(g)
    return out


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Messages of three FIFO groups sent interleaved come back grouped: within every receive each
    group is one contiguous run, and across receives every group arrives whole in send order.

    Reference: https://repost.aws/knowledge-center/sqs-fifo-messages-not-returned
    """
    sqs = ctx.client("sqs")
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-fifogrp-") + ".fifo",
        Attributes={"FifoQueue": "true"},
        tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))

    run_id = uuid.uuid4().hex[:8]
    expected = {g: [f"{g}-{n}-{run_id}" for n in range(_PER_GROUP)] for g in _GROUPS}
    for n in range(_PER_GROUP):
        for g in _GROUPS:
            sqs.send_message(
                QueueUrl=url, MessageBody=expected[g][n], MessageGroupId=g,
                MessageDeduplicationId=f"{g}-{n}-{run_id}",
            )

    seen: dict[str, list[str]] = {g: [] for g in _GROUPS}
    total = len(_GROUPS) * _PER_GROUP
    deadline = time.monotonic() + 90
    while sum(map(len, seen.values())) < total and time.monotonic() < deadline:
        batch = sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5, VisibilityTimeout=120,
            MessageSystemAttributeNames=["MessageGroupId"],
        ).get("Messages", [])
        order = [m["Attributes"]["MessageGroupId"] for m in batch]
        runs = _runs(order)
        assert len(runs) == len(set(runs)), (
            f"one receive interleaved message groups: batch group order {order!r}"
        )
        for m in batch:
            g = m["Attributes"]["MessageGroupId"]
            seen[g].append(m["Body"])
            assert seen[g] == expected[g][: len(seen[g])], (
                f"group {g!r} has so far come back as {seen[g]!r}, which is not its send order "
                f"{expected[g]!r}"
            )
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    assert seen == expected, (
        f"the queue delivered {seen!r} per group, expected every group whole in send order "
        f"{expected!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
