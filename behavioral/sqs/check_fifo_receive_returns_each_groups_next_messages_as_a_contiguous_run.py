"""fifo-receive-returns-each-groups-next-messages-as-a-contiguous-run."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fifo-receive-returns-each-groups-next-messages-as-a-contiguous-run"
GROUP = "fifo"
SERVICES = ["sqs"]

_GROUPS = ("alpha", "beta")
_PER_GROUP = 3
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


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """With two FIFO groups interleaved on a queue, each ReceiveMessage returns of a group only
    that group's next waiting messages in send order, never skipping or repeating one, and
    deleting each response's messages releases the rest until both groups drain.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/FIFO-queues-understanding-logic.html
    """
    sqs = ctx.client("sqs")
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-behav-fcrun-") + ".fifo",
        # Long enough that a received message leaves flight only by its delete, so no
        # redelivery can put an earlier message back ahead of a group's next run.
        Attributes={"FifoQueue": "true", "VisibilityTimeout": "600"},
        tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), _MISSING))

    tag = uuid.uuid4().hex[:10]
    sent = {g: [f"{g}-{tag}-{i}" for i in range(_PER_GROUP)] for g in _GROUPS}
    # Sent alternately, so the queue holds alpha-0, beta-0, alpha-1, beta-1, ...
    for i in range(_PER_GROUP):
        for g in _GROUPS:
            sqs.send_message(
                QueueUrl=url,
                MessageBody=sent[g][i],
                MessageGroupId=g,
                MessageDeduplicationId=f"{tag}-{g}-{i}",
            )

    waiting = {g: list(bodies) for g, bodies in sent.items()}
    responses: list[list[tuple[str, str]]] = []
    deadline = time.monotonic() + _remaining(ctx, 60)
    while any(waiting.values()) and time.monotonic() < deadline:
        msgs = sqs.receive_message(
            QueueUrl=url,
            MaxNumberOfMessages=10,
            WaitTimeSeconds=2,
            MessageSystemAttributeNames=["MessageGroupId"],
        ).get("Messages", [])
        if not msgs:
            continue
        pairs = [(m["Attributes"]["MessageGroupId"], m["Body"]) for m in msgs]
        responses.append(pairs)
        for g in sorted({grp for grp, _b in pairs}):
            run_of_group = [body for grp, body in pairs if grp == g]
            head = waiting.get(g, [])[: len(run_of_group)]
            assert run_of_group == head, (
                f"a response carried {run_of_group!r} of group {g!r} while {waiting.get(g)!r} "
                f"were waiting; a receive returns a group's next messages in send order"
            )
            waiting[g] = waiting[g][len(run_of_group):]
        done = sqs.delete_message_batch(
            QueueUrl=url,
            Entries=[
                {"Id": str(n), "ReceiptHandle": m["ReceiptHandle"]} for n, m in enumerate(msgs)
            ],
        )
        assert not done.get("Failed"), f"deleting a received batch failed: {done.get('Failed')!r}"
    assert not any(waiting.values()), (
        f"after responses {responses!r} the groups still held {waiting!r}; deleting each "
        f"response's messages releases every group's remaining ones"
    )

    # Every message was received once and deleted, so the queue holds none.
    want = {"ApproximateNumberOfMessages": "0", "ApproximateNumberOfMessagesNotVisible": "0"}
    counts: dict = {}
    deadline = time.monotonic() + _remaining(ctx, 60)
    while time.monotonic() < deadline:
        counts = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=sorted(want))["Attributes"]
        if counts == want:
            break
        time.sleep(2)
    assert counts == want, f"queue counters were {counts!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
