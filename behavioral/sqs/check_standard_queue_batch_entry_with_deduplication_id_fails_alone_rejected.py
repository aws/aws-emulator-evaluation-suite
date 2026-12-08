"""standard-queue-batch-entry-with-deduplication-id-fails-alone-rejected."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "standard-queue-batch-entry-with-deduplication-id-fails-alone-rejected"
GROUP = "batch-validation"
SERVICES = ["sqs"]

_DEDUP_TOKEN = "only-fifo-queues-take-this"
# The batch entry's message names neither the parameter nor the value, unlike SendMessage's.
_WANT_FAILED_MESSAGE = "The request include parameter that is not valid for this queue type"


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


def _batch(sqs, url: str, entries: list[dict]) -> dict:
    """SendMessageBatch that answers 200; a request-level refusal fails the check, quoting it."""
    try:
        return sqs.send_message_batch(QueueUrl=url, Entries=entries)
    except ClientError as exc:
        raise AssertionError(
            f"SendMessageBatch was refused as a whole instead of per entry: "
            f"{exc.response['Error']!r}"
        ) from exc


def _collect(sqs, url: str, want: int, budget_s: float) -> list[str]:
    """Receive and delete until ``want`` bodies are seen and two further polls come back empty."""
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
    """On a standard queue, a SendMessageBatch entry carrying MessageDeduplicationId fails on its own
    with InvalidParameterValue while its siblings are enqueued; the same entry without it lands.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/APIReference/API_SendMessageBatch.html
    """
    sqs = ctx.client("sqs")
    nonce = uuid.uuid4().hex[:10]
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-sqs-stddedup-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(
        _gone_ok(lambda: sqs.delete_queue(QueueUrl=url), "AWS.SimpleQueueService.NonExistentQueue")
    )

    first, carrier, last = (f"{label}-{nonce}" for label in ("first", "carrier", "last"))
    resp = _batch(sqs, url, [
        {"Id": "first", "MessageBody": first},
        {"Id": "carrier", "MessageBody": carrier, "MessageDeduplicationId": _DEDUP_TOKEN},
        {"Id": "last", "MessageBody": last},
    ])
    landed = sorted(e["Id"] for e in resp.get("Successful", []))
    assert landed == ["first", "last"], (
        f"the two plain entries should succeed and only they; Successful ids were {landed!r}"
    )
    failed = [(f["Id"], f["Code"], f["Message"], f["SenderFault"]) for f in resp.get("Failed", [])]
    want_failed = [("carrier", "InvalidParameterValue", _WANT_FAILED_MESSAGE, True)]
    assert failed == want_failed, (
        f"the entry with a deduplication id should fail alone as a sender fault; Failed was "
        f"{failed!r}"
    )

    # Independent read: only the siblings reached the queue.
    seen = _collect(sqs, url, 2, budget_s=60.0)
    assert sorted(seen) == sorted([first, last]), (
        f"the queue should hold exactly the two accepted bodies, got {seen!r}"
    )

    # Legal neighbour: the identical entry minus the deduplication id is accepted and delivered.
    again = _batch(sqs, url, [{"Id": "carrier", "MessageBody": carrier}])
    assert [e["Id"] for e in again.get("Successful", [])] == ["carrier"] and not again.get("Failed"), (
        f"the entry without MessageDeduplicationId should be accepted, got {again!r}"
    )
    delivered = _collect(sqs, url, 1, budget_s=60.0)
    assert delivered == [carrier], (
        f"the accepted neighbour should be the only message delivered, got {delivered!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
