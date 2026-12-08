"""fifo-batch-entry-without-dedup-id-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fifo-batch-entry-without-dedup-id-rejected"
GROUP = "fifo-deduplication"
SERVICES = ["sqs"]

_GONE = "AWS.SimpleQueueService.NonExistentQueue"
_NO_DEDUP = (
    "The queue should either have ContentBasedDeduplication enabled or MessageDeduplicationId "
    "provided explicitly"
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises unless the error is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises, quoting the response."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the request to be refused, but it answered {result!r}")


def _entries(tag: str, *, drop_dedup_on: str | None = None) -> list[dict]:
    entries = []
    for i in range(3):
        entry = {"Id": f"e{i}", "MessageBody": f"{tag} item {i}", "MessageGroupId": "items",
                 "MessageDeduplicationId": f"{tag}-{i}"}
        if entry["Id"] == drop_dedup_on:
            del entry["MessageDeduplicationId"]
        entries.append(entry)
    return entries


def _visible_bodies(sqs, url: str) -> list[str]:
    """Bodies one long poll hands out, each made visible again at once."""
    bodies = []
    for msg in sqs.receive_message(
        QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5
    ).get("Messages", []):
        bodies.append(msg["Body"])
        sqs.change_message_visibility(
            QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"], VisibilityTimeout=0
        )
    return bodies


def _consume(sqs, url: str, want: int, budget_s: float = 60.0) -> list[str]:
    """Bodies in delivery order, deleting each, until ``want`` arrived or the budget runs out."""
    bodies: list[str] = []
    deadline = time.monotonic() + budget_s
    while len(bodies) < want and time.monotonic() < deadline:
        for msg in sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2
        ).get("Messages", []):
            bodies.append(msg["Body"])
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return bodies


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """On a FIFO queue without content-based dedup, a SendMessageBatch whose one entry lacks a
    MessageDeduplicationId is refused whole and enqueues none of its entries.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/APIReference/API_SendMessageBatchRequestEntry.html
    """
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-fifo-nodd-") + ".fifo"
    url = sqs.create_queue(
        QueueName=name, Attributes={"FifoQueue": "true"}, tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), _GONE))

    got = _refusal(lambda: sqs.send_message_batch(
        QueueUrl=url, Entries=_entries("broken", drop_dedup_on="e1")))
    assert got == ("InvalidParameterValue", _NO_DEDUP), (
        f"batch with one dedup-less entry answered {got!r}, expected "
        f"{('InvalidParameterValue', _NO_DEDUP)!r}"
    )

    seen = _visible_bodies(sqs, url)
    assert seen == [], f"the refused batch enqueued {seen!r}"

    control = sqs.send_message_batch(QueueUrl=url, Entries=_entries("whole"))
    assert control.get("Failed", []) == [], f"complete batch failed {control.get('Failed')!r}"
    assert sorted(e["Id"] for e in control["Successful"]) == ["e0", "e1", "e2"], (
        f"complete batch Successful ids {sorted(e['Id'] for e in control['Successful'])!r}"
    )
    seen = _consume(sqs, url, 3)
    assert seen == [f"whole item {i}" for i in range(3)], (
        f"after the complete batch the queue delivered {seen!r}, expected its three items in order"
    )
    tail = _visible_bodies(sqs, url)
    assert tail == [], f"after the complete batch drained, the queue still held {tail!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
