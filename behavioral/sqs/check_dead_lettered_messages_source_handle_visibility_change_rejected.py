"""dead-lettered-messages-source-handle-visibility-change-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "dead-lettered-messages-source-handle-visibility-change-rejected"
GROUP = "dead-letter-redrive"
SERVICES = ["sqs"]

_QUEUE_GONE = "AWS.SimpleQueueService.NonExistentQueue"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the queue's own not-found code means it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """(code, message) of the error ``fn`` raises; an unexpected success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _wait_budget(ctx, cap_s: float) -> float:
    """``cap_s``, or what the runner has left less a margin for cleanup."""
    left = ctx.time_left()
    left = 900.0 if left is None else left
    return max(5.0, min(cap_s, left - 60))


def _make_queue(ctx, sqs, name: str, attributes: dict) -> tuple[str, str]:
    url = sqs.create_queue(QueueName=name, Attributes=attributes, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), _QUEUE_GONE))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    return url, arn


def _receive_one(sqs, url: str, body: str, visibility: int) -> dict:
    """Long-poll ``url`` until ``body`` is returned, hidden for ``visibility`` seconds."""
    for _ in range(6):
        got = sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, VisibilityTimeout=visibility, WaitTimeSeconds=2,
        ).get("Messages", [])
        for m in got:
            if m["Body"] == body:
                return m
    raise AssertionError(f"{body!r} was never received from its queue")


def _exhaust(sqs, url: str, body: str) -> str:
    """Receive ``body`` with zero visibility until it leaves ``url``; its first receipt handle."""
    first = None
    for _ in range(12):
        got = [m for m in sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=1, VisibilityTimeout=0, WaitTimeSeconds=2,
        ).get("Messages", []) if m["Body"] == body]
        if got and first is None:
            first = got[0]["ReceiptHandle"]
            assert isinstance(first, str) and len(first) > 20, (
                f"the receive issued a receipt handle of type {type(first).__name__} and length "
                f"{len(first) if isinstance(first, str) else 0}, expected a non-empty opaque string"
            )
        elif not got and first is not None:
            return first
    raise AssertionError(f"{body!r} {'never left' if first else 'never reached'} its source queue")


def _dlq_bodies(ctx, sqs, dlq_url: str, want: str) -> list:
    """Peek the DLQ with zero visibility until ``want`` is seen; the bodies seen on that read."""
    deadline = time.monotonic() + _wait_budget(ctx, 90)
    while True:
        bodies = [m["Body"] for m in sqs.receive_message(
            QueueUrl=dlq_url, MaxNumberOfMessages=1, VisibilityTimeout=0, WaitTimeSeconds=1,
        ).get("Messages", [])]
        if want in bodies or time.monotonic() > deadline:
            return bodies
        time.sleep(1)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """Once a message moves to its DLQ, the receipt handle its source issued is refused for a
    visibility change and a delete through it leaves the DLQ copy in place, while a held message's
    handle on the same source still changes its visibility.
    """
    sqs = ctx.client("sqs")
    stem = ctx.unique_name("sim2real-dl-handle-")
    dlq_url, dlq_arn = _make_queue(ctx, sqs, stem + "-dl", {})
    src_url, _ = _make_queue(
        ctx, sqs, stem + "-src",
        {"RedrivePolicy": json.dumps({"deadLetterTargetArn": dlq_arn, "maxReceiveCount": 3})},
    )

    sqs.send_message(QueueUrl=src_url, MessageBody="poison")
    first = _exhaust(sqs, src_url, "poison")
    assert _dlq_bodies(ctx, sqs, dlq_url, "poison") == ["poison"], "the message never reached the DLQ"

    code, message = _refusal(lambda: sqs.change_message_visibility(
        QueueUrl=src_url, ReceiptHandle=first, VisibilityTimeout=300))
    assert code == "InvalidParameterValue", (
        f"a visibility change through the dead-lettered message's source handle gave {code!r}, "
        "expected InvalidParameterValue"
    )
    tail = (
        " for parameter ReceiptHandle is invalid. Reason: Message does not exist or is not available "
        "for visibility timeout change."
    )
    assert message.startswith("Value ") and message.endswith(tail), (
        f"the refusal's message, {len(message)} characters long, is not 'Value <handle>{tail}'"
    )

    sqs.delete_message(QueueUrl=src_url, ReceiptHandle=first)
    assert _dlq_bodies(ctx, sqs, dlq_url, "poison") == ["poison"], (
        "a delete through the source's stale handle removed the dead-lettered copy"
    )

    sqs.send_message(QueueUrl=src_url, MessageBody="healthy")
    held = _receive_one(sqs, src_url, "healthy", 300)
    sqs.change_message_visibility(QueueUrl=src_url, ReceiptHandle=held["ReceiptHandle"], VisibilityTimeout=0)
    again = _receive_one(sqs, src_url, "healthy", 300)
    assert again["MessageId"] == held["MessageId"], (
        "the message released by a visibility change came back under a different MessageId"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
