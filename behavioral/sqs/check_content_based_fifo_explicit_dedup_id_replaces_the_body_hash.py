"""content-based-fifo-explicit-dedup-id-replaces-the-body-hash."""
from __future__ import annotations

import hashlib
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'content-based-fifo-explicit-dedup-id-replaces-the-body-hash'
GROUP = 'fifo-deduplication'
SERVICES = ['sqs']

_GONE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the queue's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _body_hash(body: str) -> str:
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


def _take_all(sqs, url: str, want: int) -> list[tuple[str, str, str]]:
    """(MessageId, Body, MessageDeduplicationId) of each message, deleted as it is read."""
    seen: list[tuple[str, str, str]] = []
    quiet = 0
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline and quiet < 2:
        got = sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2,
            MessageSystemAttributeNames=["MessageDeduplicationId"],
        ).get("Messages", [])
        for m in got:
            seen.append((m["MessageId"], m["Body"], m["Attributes"]["MessageDeduplicationId"]))
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
        quiet = quiet + 1 if not got and len(seen) >= want else 0
    return seen


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """On a content-based FIFO queue an explicit MessageDeduplicationId replaces the body hash:
    a new body under a used id is dropped, and that body's own hash stays unused.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/APIReference/API_SendMessage.html
    """
    sqs = ctx.client("sqs")
    run_id = uuid.uuid4().hex[:10]
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-cbd-") + ".fifo",
        Attributes={"FifoQueue": "true", "ContentBasedDeduplication": "true"},
        tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), *_GONE))

    token = f"order-{run_id}"
    alpha = f"alpha payload {run_id}"
    beta = f"beta payload {run_id}"

    def send(body: str, **extra) -> str:
        return sqs.send_message(QueueUrl=url, MessageBody=body, MessageGroupId="orders",
                                **extra)["MessageId"]

    first = send(alpha, MessageDeduplicationId=token)
    repeat = send(beta, MessageDeduplicationId=token)
    assert repeat == first, (
        f"a different body under an already-used explicit id must be treated as a duplicate and "
        f"answer the original MessageId {first!r}; got {repeat!r}")

    # beta's hash was never used: the explicit id replaced it on the dropped send.
    beta_hashed = send(beta)
    assert beta_hashed != first, (
        f"an id-less send of the body dropped under the explicit id was collapsed into it "
        f"({beta_hashed!r}); the body hash must not have been consumed")
    alpha_hashed = send(alpha)
    assert alpha_hashed not in (first, beta_hashed), (
        f"an id-less send of the first body returned an existing MessageId {alpha_hashed!r}; "
        f"its hash was never used, because that send carried an explicit id")

    seen = _take_all(sqs, url, 3)
    expected = [
        (first, alpha, token),
        (beta_hashed, beta, _body_hash(beta)),
        (alpha_hashed, alpha, _body_hash(alpha)),
    ]
    assert seen == expected, (
        f"the queue must hold exactly three messages in send order, each carrying the id that "
        f"deduplicated it (explicit, then the SHA-256 of each body): got {seen!r}, "
        f"expected {expected!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
