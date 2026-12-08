"""fifo-send-with-empty-message-group-id-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fifo-send-with-empty-message-group-id-rejected"
GROUP = "fifo"
SERVICES = ["sqs"]

_GONE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")
_MISSING_GROUP = "The request must contain the parameter MessageGroupId."


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the send to be refused, but it was accepted: {result!r}")


def _bodies(sqs, url: str, want: int, budget_s: float = 60.0) -> list:
    """Bodies received and deleted until ``want`` arrived, plus one final poll."""
    got: dict = {}
    deadline = time.monotonic() + budget_s
    while len(got) < want and time.monotonic() < deadline:
        for m in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                                     WaitTimeSeconds=2).get("Messages", []):
            got[m["MessageId"]] = m["Body"]
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    for m in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                                 WaitTimeSeconds=2).get("Messages", []):
        got[m["MessageId"]] = m["Body"]
    return sorted(got.values())


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A FIFO SendMessage whose MessageGroupId is the empty string is refused as if the parameter
    were absent (MissingParameter) and enqueues nothing; a one-character group id is accepted.
    """
    sqs = ctx.client("sqs")
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-fifo-emptygrp-") + ".fifo",
        Attributes={"FifoQueue": "true", "ContentBasedDeduplication": "true"},
        tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), *_GONE))

    sqs.send_message(QueueUrl=url, MessageBody="grouped-control", MessageGroupId="g")

    got = _refusal(lambda: sqs.send_message(
        QueueUrl=url, MessageBody="ungrouped-subject", MessageGroupId=""))
    assert got == ("MissingParameter", _MISSING_GROUP), f"empty group id refusal was {got!r}"

    bodies = _bodies(sqs, url, want=1)
    assert bodies == ["grouped-control"], (
        f"the queue held {bodies!r}; the refused send must not be enqueued"
    )

    sqs.send_message(QueueUrl=url, MessageBody="ungrouped-subject", MessageGroupId="h")
    bodies = _bodies(sqs, url, want=1)
    assert bodies == ["ungrouped-subject"], f"the same body with group 'h' delivered {bodies!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
