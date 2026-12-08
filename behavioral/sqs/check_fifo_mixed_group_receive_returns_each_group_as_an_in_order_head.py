"""fifo-mixed-group-receive-returns-each-group-as-an-in-order-head."""
from __future__ import annotations

import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fifo-mixed-group-receive-returns-each-group-as-an-in-order-head"
GROUP = "fifo"
SERVICES = ["sqs"]

_GROUP_SIZES = {"alpha": 4, "bravo": 3, "charlie": 3, "delta": 2}
# Fewer than the group count, so a capped first receive always leaves a group visible.
_FIRST_CAP = 3
_MAX_ROUNDS = 10


def _drop_queue(sqs, url: str):
    def undo() -> None:
        try:
            sqs.delete_queue(QueueUrl=url)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AWS.SimpleQueueService.NonExistentQueue":
                raise

    return undo


def _batch(sqs, url: str, limit: int = 10) -> list:
    resp = sqs.receive_message(
        QueueUrl=url,
        MaxNumberOfMessages=limit,
        WaitTimeSeconds=5,
        MessageSystemAttributeNames=["MessageGroupId"],
    )
    return resp.get("Messages", [])


def _take_heads(batch: list, pending: dict, held: set, label: str) -> set:
    """Check each group's share of ``batch`` is the in-order head of what it still owes."""
    per_group: dict = {}
    for m in batch:
        group = m["Attributes"]["MessageGroupId"]
        assert m["Body"].split("|")[1] == group, (
            f"{label}: body {m['Body']!r} came back under MessageGroupId {group!r}"
        )
        per_group.setdefault(group, []).append(m["Body"])
    clash = sorted(set(per_group) & held)
    assert not clash, (
        f"{label}: returned more of group(s) {clash!r} while earlier messages of them were "
        f"still in flight; batch was {[m['Body'] for m in batch]!r}"
    )
    for group, bodies in per_group.items():
        head = pending[group][: len(bodies)]
        assert bodies == head, (
            f"{label}: group {group!r} came back as {bodies!r}, expected its next "
            f"{len(bodies)} in send order {head!r}"
        )
        del pending[group][: len(bodies)]
    return set(per_group)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A FIFO receive over interleaved groups returns, per group, the next messages in send order,
    mixes groups that each hold fewer than 10 messages, and never returns more of a group whose
    earlier messages are still in flight.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/FIFO-queues-understanding-logic.html
    """
    sqs = ctx.client("sqs")
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-fifomix-") + ".fifo",
        Attributes={"FifoQueue": "true", "VisibilityTimeout": "120"},
        tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_drop_queue(sqs, url))

    run_id = uuid.uuid4().hex[:10]
    pending = {g: [f"{run_id}|{g}|{i}" for i in range(n)] for g, n in _GROUP_SIZES.items()}
    expected_all = sorted(b for bodies in pending.values() for b in bodies)
    longest = max(_GROUP_SIZES.values())
    # Interleave the groups on send: alpha-0, bravo-0, charlie-0, alpha-1, ...
    for i in range(longest):
        for group, bodies in pending.items():
            if i < len(bodies):
                sqs.send_message(
                    QueueUrl=url,
                    MessageBody=bodies[i],
                    MessageGroupId=group,
                    MessageDeduplicationId=f"{run_id}-{group}-{i}",
                )

    pending = {g: list(b) for g, b in pending.items()}
    received: list = []
    widest = 0

    # Hold leg: a capped receive holds at most _FIRST_CAP groups; the rest stay deliverable.
    first = _batch(sqs, url, _FIRST_CAP)
    assert first, "a receive on a FIFO queue holding visible messages returned none"
    assert len(first) <= _FIRST_CAP, (
        f"receive capped at {_FIRST_CAP} returned {len(first)} messages"
    )
    held = _take_heads(first, pending, set(), "capped first receive")
    widest = max(widest, len(held))
    second = _batch(sqs, url)
    assert second, (
        f"receive while group(s) {sorted(held)!r} were in flight returned nothing, though "
        f"group(s) {sorted(g for g in pending if g not in held)!r} still had visible messages"
    )
    freed = _take_heads(second, pending, held, "receive with groups held")
    widest = max(widest, len(freed))
    for m in first + second:
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
        received.append(m["Body"])

    for round_no in range(_MAX_ROUNDS):
        if not any(pending.values()):
            break
        batch = _batch(sqs, url)
        widest = max(widest, len(_take_heads(batch, pending, set(), f"drain receive {round_no}")))
        for m in batch:
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
            received.append(m["Body"])

    leftover = {g: b for g, b in pending.items() if b}
    assert not leftover, f"messages never received after {_MAX_ROUNDS} receives: {leftover!r}"
    assert sorted(received) == expected_all, (
        f"received {sorted(received)!r}, expected each sent body exactly once {expected_all!r}"
    )
    assert widest > 1, (
        "no receive returned more than one message group, though every group held fewer than "
        "10 messages"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
