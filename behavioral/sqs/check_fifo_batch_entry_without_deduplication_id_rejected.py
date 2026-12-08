"""fifo-batch-entry-without-deduplication-id-rejected."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fifo-batch-entry-without-deduplication-id-rejected"
GROUP = "batch-validation"
SERVICES = ["sqs"]

_WANT = (
    "InvalidParameterValue",
    "The queue should either have ContentBasedDeduplication enabled or MessageDeduplicationId "
    "provided explicitly",
)


def _gone_ok(undo, *not_found: str):
    """Wrap a delete so that only the queue's own not-found codes are swallowed."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return _run


def _refusal(call) -> tuple[str, str]:
    """``(code, message)`` of the request-level error ``call`` raises; acceptance fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the batch was accepted at the request level: {answer!r}")


def _drain_in_order(sqs, url: str, want: int, budget_s: float) -> list[str]:
    """Receive and delete one group's messages until ``want`` arrive and two polls come back empty."""
    bodies: list[str] = []
    quiet = 0
    deadline = time.monotonic() + budget_s
    while time.monotonic() < deadline and (len(bodies) < want or quiet < 2):
        got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2).get(
            "Messages", []
        )
        quiet = 0 if got else quiet + 1
        for m in got:
            bodies.append(m["Body"])
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return bodies


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """On a FIFO queue without content-based deduplication, one SendMessageBatch entry lacking
    MessageDeduplicationId refuses the whole batch and enqueues nothing; with the id it all lands.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/APIReference/API_SendMessageBatchRequestEntry.html
    """
    sqs = ctx.client("sqs")
    nonce = uuid.uuid4().hex[:10]
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-sqs-fifonodedup-") + ".fifo",
        Attributes={"FifoQueue": "true", "ContentBasedDeduplication": "false"},
        tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(
        _gone_ok(lambda: sqs.delete_queue(QueueUrl=url), "AWS.SimpleQueueService.NonExistentQueue")
    )

    bodies = [f"step-{i}-{nonce}" for i in range(3)]

    def entries(drop_middle_id: bool) -> list[dict]:
        out = []
        for i, body in enumerate(bodies):
            e = {"Id": f"e{i}", "MessageBody": body, "MessageGroupId": "orders"}
            if not (drop_middle_id and i == 1):
                e["MessageDeduplicationId"] = f"{nonce}-{i}"
            out.append(e)
        return out

    got = _refusal(lambda: sqs.send_message_batch(QueueUrl=url, Entries=entries(True)))
    assert got == _WANT, f"a batch with one id-less entry should be refused with {_WANT!r}, got {got!r}"

    # Independent read: neither the id-less entry nor its valid siblings were enqueued.
    leaked = _drain_in_order(sqs, url, 0, budget_s=30.0)
    assert leaked == [], f"the refused batch must enqueue nothing, yet the queue held {leaked!r}"

    # Legal neighbour: the same batch with the missing id supplied is accepted whole, in order.
    ok = sqs.send_message_batch(QueueUrl=url, Entries=entries(False))
    assert sorted(e["Id"] for e in ok.get("Successful", [])) == ["e0", "e1", "e2"] and not ok.get(
        "Failed"
    ), f"the batch with every deduplication id should be accepted whole, got {ok!r}"
    delivered = _drain_in_order(sqs, url, 3, budget_s=60.0)
    assert delivered == bodies, (
        f"the accepted batch should arrive once each in entry order, got {delivered!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
