"""list-message-move-tasks-default-returns-only-the-newest-task."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-message-move-tasks-default-returns-only-the-newest-task"
GROUP = "message-move"
SERVICES = ["sqs"]

_GONE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")
_SETTLED = ("COMPLETED", "CANCELLED", "FAILED")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on anything but the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _arn(sqs, url: str) -> str:
    return sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]


def _dead_letter_one(sqs, src_url: str, dlq_url: str, body: str, budget_s: float = 90.0) -> None:
    """Send ``body`` to the source, receive it past maxReceiveCount=1 until the DLQ yields it,
    then release it there so a move task finds it."""
    sqs.send_message(QueueUrl=src_url, MessageBody=body)
    deadline = time.monotonic() + budget_s
    while True:
        sqs.receive_message(QueueUrl=src_url, WaitTimeSeconds=1, VisibilityTimeout=0)
        got = sqs.receive_message(QueueUrl=dlq_url, WaitTimeSeconds=1).get("Messages", [])
        if got:
            assert got[0]["Body"] == body, f"the DLQ held {got[0]['Body']!r}, expected {body!r}"
            sqs.change_message_visibility(
                QueueUrl=dlq_url, ReceiptHandle=got[0]["ReceiptHandle"], VisibilityTimeout=0
            )
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"message {body!r} never reached the dead-letter queue")


def _tasks(sqs, dlq_arn: str, **kw) -> list[dict]:
    return sqs.list_message_move_tasks(SourceArn=dlq_arn, **kw)["Results"]


def _until_settled(sqs, dlq_arn: str, started: int, budget_s: float = 240.0) -> dict:
    """The task started at ``started`` once it reaches a terminal status."""
    deadline = time.monotonic() + budget_s
    while True:
        mine = [t for t in _tasks(sqs, dlq_arn, MaxResults=10) if t["StartedTimestamp"] == started]
        if mine and mine[0]["Status"] in _SETTLED:
            return mine[0]
        if time.monotonic() > deadline:
            raise AssertionError(f"move task never settled; last listing entry {mine!r}")
        time.sleep(2)


def _newest_other_than(sqs, dlq_arn: str, seen: set, budget_s: float = 60.0) -> dict:
    """The default listing's entry once it names a task not in ``seen`` (started times)."""
    deadline = time.monotonic() + budget_s
    while True:
        listed = _tasks(sqs, dlq_arn)
        if listed and listed[0]["StartedTimestamp"] not in seen:
            assert len(listed) == 1, f"the default listing held {len(listed)} entries"
            return listed[0]
        if time.monotonic() > deadline:
            raise AssertionError(f"the started task never became the listed newest: {listed!r}")
        time.sleep(2)


def _take(sqs, url: str, body: str, budget_s: float = 60.0) -> None:
    """Receive and delete ``body`` from ``url``; raise if it never shows up."""
    deadline = time.monotonic() + budget_s
    while time.monotonic() < deadline:
        for m in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2).get(
            "Messages", []
        ):
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
            if m["Body"] == body:
                return
            raise AssertionError(f"the source queue returned {m['Body']!r} while {body!r} was due")
    raise AssertionError(f"{body!r} never returned to the source queue")


def _stop_running(sqs, dlq_arn: str, budget_s: float = 60.0) -> None:
    """Cancel any still-running move task on the DLQ and wait until none is active."""
    deadline = time.monotonic() + budget_s
    for t in _tasks(sqs, dlq_arn, MaxResults=10):
        if t["Status"] == "RUNNING" and t.get("TaskHandle"):
            sqs.cancel_message_move_task(TaskHandle=t["TaskHandle"])
    while any(t["Status"] in ("RUNNING", "CANCELLING") for t in _tasks(sqs, dlq_arn, MaxResults=10)):
        if time.monotonic() > deadline:
            raise AssertionError("a move task on the dead-letter queue is still active")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """ListMessageMoveTasks without MaxResults lists only the most recent task of a DLQ, with its
    explicit destination and rate; MaxResults=10 lists both, the older without either field.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/APIReference/API_ListMessageMoveTasks.html
    """
    sqs = ctx.client("sqs")
    dlq_url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-mvlist-dlq-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=dlq_url), *_GONE))
    dlq_arn = _arn(sqs, dlq_url)
    redrive = json.dumps({"deadLetterTargetArn": dlq_arn, "maxReceiveCount": 1})
    src_url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-mvlist-src-"),
        Attributes={"RedrivePolicy": redrive},
        tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=src_url), *_GONE))
    src_arn = _arn(sqs, src_url)
    ctx.on_cleanup(lambda: _stop_running(sqs, dlq_arn))

    # First task: no destination and no rate given, so both stay unset on its entry.
    _dead_letter_one(sqs, src_url, dlq_url, "first-redrive")
    sqs.start_message_move_task(SourceArn=dlq_arn)
    first = _until_settled(sqs, dlq_arn, _newest_other_than(sqs, dlq_arn, set())["StartedTimestamp"])
    assert first["Status"] == "COMPLETED", f"first move task ended {first['Status']!r}"
    _take(sqs, src_url, "first-redrive")

    # Second task: explicit destination and rate.
    _dead_letter_one(sqs, src_url, dlq_url, "second-redrive")
    sqs.start_message_move_task(SourceArn=dlq_arn, DestinationArn=src_arn, MaxNumberOfMessagesPerSecond=5)
    seen = {first["StartedTimestamp"]}
    second = _until_settled(sqs, dlq_arn, _newest_other_than(sqs, dlq_arn, seen)["StartedTimestamp"])
    assert second["Status"] == "COMPLETED", f"second move task ended {second['Status']!r}"
    assert second["StartedTimestamp"] > first["StartedTimestamp"], (
        f"second task started at {second['StartedTimestamp']}, not after {first['StartedTimestamp']}"
    )

    default = _tasks(sqs, dlq_arn)
    assert [t["StartedTimestamp"] for t in default] == [second["StartedTimestamp"]], (
        f"the default listing gave started times {[t['StartedTimestamp'] for t in default]!r}, "
        f"expected only the newest {second['StartedTimestamp']}"
    )
    newest = default[0]
    assert newest["DestinationArn"] == src_arn, "the newest task's DestinationArn is not the source"
    assert newest["MaxNumberOfMessagesPerSecond"] == 5, (
        f"the newest task's rate was {newest.get('MaxNumberOfMessagesPerSecond')!r}, expected 5"
    )
    assert "TaskHandle" not in newest, "a COMPLETED task's listing entry still carries a TaskHandle"

    both = {t["StartedTimestamp"]: t for t in _tasks(sqs, dlq_arn, MaxResults=10)}
    assert set(both) == {first["StartedTimestamp"], second["StartedTimestamp"]}, (
        f"MaxResults=10 listed {len(both)} tasks with started times {sorted(both)!r}"
    )
    older = both[first["StartedTimestamp"]]
    assert "DestinationArn" not in older and "MaxNumberOfMessagesPerSecond" not in older, (
        f"the task started with neither destination nor rate lists keys {sorted(older)!r}"
    )

    # The second redriven message is back on the source queue too.
    _take(sqs, src_url, "second-redrive")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
