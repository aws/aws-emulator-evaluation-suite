"""list-message-move-tasks-defaults-to-the-most-recent-task."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-message-move-tasks-defaults-to-the-most-recent-task"
GROUP = "message-move"
SERVICES = ["sqs"]

_GONE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")
_TERMINAL = ("COMPLETED", "CANCELLED", "FAILED")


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


def _queue(ctx, sqs, label: str, attributes: dict | None = None) -> tuple[str, str]:
    url = sqs.create_queue(
        QueueName=ctx.unique_name(f"sim2real-mmt-{label}-"),
        Attributes=attributes or {}, tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), *_GONE))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    return url, arn


def _await_visible(sqs, url: str, count: int, budget_s: float) -> None:
    """Poll until the queue's approximate visible count reads ``count``, which a task sizes from."""
    deadline = time.monotonic() + budget_s
    while True:
        attrs = sqs.get_queue_attributes(
            QueueUrl=url, AttributeNames=["ApproximateNumberOfMessages"])["Attributes"]
        if int(attrs["ApproximateNumberOfMessages"]) == count:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"queue never showed {count} visible messages: {attrs!r}")
        time.sleep(2)


def _run_task(sqs, dlq_arn: str, dest_arn: str, nth: int, budget_s: float) -> None:
    """Start the ``nth`` move task and poll until it is listed, terminal and COMPLETED."""
    handle = sqs.start_message_move_task(SourceArn=dlq_arn, DestinationArn=dest_arn)["TaskHandle"]
    deadline = time.monotonic() + budget_s
    while True:
        tasks = sqs.list_message_move_tasks(SourceArn=dlq_arn, MaxResults=10)["Results"]
        mine = [t for t in tasks if t.get("TaskHandle") == handle]
        latest = max(tasks, key=lambda t: t["StartedTimestamp"]) if tasks else {}
        if len(tasks) >= nth and not mine and latest.get("Status") in _TERMINAL:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"move task {nth} not terminal within {budget_s}s: {tasks!r}")
        time.sleep(2)
    assert latest["Status"] == "COMPLETED", f"move task ended {latest.get('Status')!r}: {latest!r}"


def _drain_bodies(sqs, url: str, budget_s: float = 60.0) -> list:
    """Bodies received and deleted until three consecutive long polls come back empty."""
    bodies: dict = {}
    idle = 0
    deadline = time.monotonic() + budget_s
    while idle < 3 and time.monotonic() < deadline:
        msgs = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                                   WaitTimeSeconds=2).get("Messages", [])
        idle = 0 if msgs else idle + 1
        for m in msgs:
            bodies[m["MessageId"]] = m["Body"]
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return list(bodies.values())


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """ListMessageMoveTasks without MaxResults lists only the most recent of two completed tasks on
    a dead-letter queue, MaxResults=10 lists both as COMPLETED between the same queues, and every
    message is either on the destination or still on the dead-letter queue, exactly once.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/APIReference/API_ListMessageMoveTasks.html
    """
    sqs = ctx.client("sqs")
    dlq_url, dlq_arn = _queue(ctx, sqs, "dlq")
    _queue(ctx, sqs, "src", {"RedrivePolicy": json.dumps(
        {"deadLetterTargetArn": dlq_arn, "maxReceiveCount": "3"})})
    dest_url, dest_arn = _queue(ctx, sqs, "dest")
    budget = min(240.0, max(30.0, ctx.time_left() / 3))

    first_batch = ["wave1-a", "wave1-b"]
    for body in first_batch:
        sqs.send_message(QueueUrl=dlq_url, MessageBody=body)
    _await_visible(sqs, dlq_url, len(first_batch), budget)
    _run_task(sqs, dlq_arn, dest_arn, 1, budget)

    second_batch = ["wave2-a", "wave2-b", "wave2-c"]
    for body in second_batch:
        sqs.send_message(QueueUrl=dlq_url, MessageBody=body)
    _await_visible(sqs, dlq_url, len(second_batch), budget)
    _run_task(sqs, dlq_arn, dest_arn, 2, budget)

    moved = _drain_bodies(sqs, dest_url)
    left = _drain_bodies(sqs, dlq_url)
    assert moved, "no message reached the destination queue"
    assert sorted(moved + left) == sorted(first_batch + second_batch), (
        f"messages were not conserved: destination {sorted(moved)!r}, dead-letter queue {sorted(left)!r}"
    )

    default = sqs.list_message_move_tasks(SourceArn=dlq_arn)["Results"]
    assert len(default) == 1, f"default listing returned {len(default)} tasks, expected 1"
    both = sqs.list_message_move_tasks(SourceArn=dlq_arn, MaxResults=10)["Results"]
    assert len(both) == 2, f"MaxResults=10 listed {len(both)} tasks, expected the 2 started"
    oldest, newest = sorted(both, key=lambda t: t["StartedTimestamp"])
    assert default[0]["StartedTimestamp"] == newest["StartedTimestamp"], (
        "the default listing is not the most recently started task: started "
        f"{default[0]['StartedTimestamp'] - oldest['StartedTimestamp']} ms after the first task, "
        f"the newest {newest['StartedTimestamp'] - oldest['StartedTimestamp']} ms after"
    )
    for t in both:
        assert (t["Status"], t["SourceArn"], t["DestinationArn"]) == ("COMPLETED", dlq_arn, dest_arn), (
            f"task status {t['Status']!r}, source matches {t['SourceArn'] == dlq_arn}, "
            f"destination matches {t['DestinationArn'] == dest_arn}"
        )
        assert "TaskHandle" not in t, "a completed task still lists a TaskHandle"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
