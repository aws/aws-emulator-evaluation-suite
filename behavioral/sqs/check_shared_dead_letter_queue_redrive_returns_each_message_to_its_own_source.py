"""shared-dead-letter-queue-redrive-returns-each-message-to-its-own-source."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "shared-dead-letter-queue-redrive-returns-each-message-to-its-own-source"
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


def _exhaust(sqs, url: str, body: str) -> None:
    """Receive ``body`` with a zero visibility timeout until a receive no longer returns it."""
    seen = 0
    for _ in range(8):
        got = sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, VisibilityTimeout=0, WaitTimeSeconds=2
        ).get("Messages", [])
        bodies = [m["Body"] for m in got]
        if body in bodies:
            seen += 1
        elif seen:
            return
    raise AssertionError(f"{body!r} was received {seen} time(s) and never left its source queue")


def _dlq_sources(ctx, sqs, dlq_url: str, want: dict) -> dict:
    """Peek the DLQ (zero visibility) until every body in ``want`` is seen; body -> source ARN."""
    found: dict = {}
    deadline = time.monotonic() + _wait_budget(ctx, 90)
    while True:
        got = sqs.receive_message(
            QueueUrl=dlq_url, MaxNumberOfMessages=10, VisibilityTimeout=0, WaitTimeSeconds=1,
            MessageSystemAttributeNames=["DeadLetterQueueSourceArn"],
        ).get("Messages", [])
        for m in got:
            found[m["Body"]] = m.get("Attributes", {}).get("DeadLetterQueueSourceArn")
        if set(want) <= set(found) or time.monotonic() > deadline:
            return found
        time.sleep(1)


def _task_status(ctx, sqs, dlq_arn: str) -> str:
    """Poll the DLQ's newest move task until it reaches a terminal status."""
    deadline = time.monotonic() + _wait_budget(ctx, 180)
    while True:
        results = sqs.list_message_move_tasks(SourceArn=dlq_arn).get("Results", [])
        status = results[0]["Status"] if results else None
        if status in ("COMPLETED", "FAILED", "CANCELLED") or time.monotonic() > deadline:
            return status
        time.sleep(2)


def _collect(ctx, sqs, url: str) -> list:
    """Bodies received from ``url`` (hidden for a minute once read) until one arrives or time ends."""
    bodies: list = []
    deadline = time.monotonic() + _wait_budget(ctx, 90)
    while not bodies and time.monotonic() < deadline:
        got = sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, VisibilityTimeout=60, WaitTimeSeconds=2
        ).get("Messages", [])
        bodies += [m["Body"] for m in got]
    return bodies


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """With one DLQ shared by two source queues, a move task with no DestinationArn returns each
    dead-lettered message to the queue it came from and to no other.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/APIReference/API_StartMessageMoveTask.html
    """
    sqs = ctx.client("sqs")
    stem = ctx.unique_name("sim2real-shared-dlq-")
    dlq_url, dlq_arn = _make_queue(ctx, sqs, stem + "-dl", {})
    redrive = json.dumps({"deadLetterTargetArn": dlq_arn, "maxReceiveCount": 1})
    east_url, east_arn = _make_queue(ctx, sqs, stem + "-east", {"RedrivePolicy": redrive})
    west_url, west_arn = _make_queue(ctx, sqs, stem + "-west", {"RedrivePolicy": redrive})

    sqs.send_message(QueueUrl=east_url, MessageBody="order-from-east")
    sqs.send_message(QueueUrl=west_url, MessageBody="order-from-west")
    _exhaust(sqs, east_url, "order-from-east")
    _exhaust(sqs, west_url, "order-from-west")

    origins = _dlq_sources(ctx, sqs, dlq_url, {"order-from-east", "order-from-west"})
    assert origins == {"order-from-east": east_arn, "order-from-west": west_arn}, (
        f"the DLQ held {sorted(origins)!r} with sources matching east/west "
        f"{[origins.get(b) == a for b, a in (('order-from-east', east_arn), ('order-from-west', west_arn))]!r}"
    )

    sqs.start_message_move_task(SourceArn=dlq_arn)
    status = _task_status(ctx, sqs, dlq_arn)
    assert status == "COMPLETED", f"the move task settled on {status!r}, expected COMPLETED"

    east_bodies = _collect(ctx, sqs, east_url)
    west_bodies = _collect(ctx, sqs, west_url)
    assert east_bodies == ["order-from-east"], (
        f"the east source received {east_bodies!r} after the redrive, expected only its own message"
    )
    assert west_bodies == ["order-from-west"], (
        f"the west source received {west_bodies!r} after the redrive, expected only its own message"
    )
    for side, url in (("east", east_url), ("west", west_url)):
        surplus = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5).get("Messages", [])
        assert surplus == [], (
            f"the {side} source later received {[m['Body'] for m in surplus]!r}; "
            "the redrive must deliver one copy, to the message's own source only"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
