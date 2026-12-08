"""cancel-completed-message-move-task-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cancel-completed-message-move-task-rejected"
GROUP = "message-move"
SERVICES = ["sqs"]

_GONE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")
_FINAL = ("COMPLETED", "CANCELLED", "FAILED")
_BATCH = 6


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


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the cancel was expected to be refused but succeeded: {answer!r}")


def _queue_arn(sqs, url: str) -> str:
    return sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]


def _visible(sqs, url: str) -> int:
    attrs = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["ApproximateNumberOfMessages"])
    return int(attrs["Attributes"]["ApproximateNumberOfMessages"])


def _fill_dlq(sqs, src_url: str, dlq_url: str, want: int, budget_s: float = 120.0) -> None:
    """Receive the source past maxReceiveCount=1 until ``want`` distinct messages are received
    from the DLQ, then release them there so a move task finds every one."""
    deadline = time.monotonic() + budget_s
    held: dict[str, str] = {}
    while len(held) < want:
        if time.monotonic() > deadline:
            raise AssertionError(f"only {len(held)} of {want} messages reached the dead-letter queue")
        sqs.receive_message(QueueUrl=src_url, MaxNumberOfMessages=10, WaitTimeSeconds=1, VisibilityTimeout=0)
        for m in sqs.receive_message(
            QueueUrl=dlq_url, MaxNumberOfMessages=10, WaitTimeSeconds=1, VisibilityTimeout=60
        ).get("Messages", []):
            held[m["MessageId"]] = m["ReceiptHandle"]
    for handle in held.values():
        sqs.change_message_visibility(QueueUrl=dlq_url, ReceiptHandle=handle, VisibilityTimeout=0)


def _listed(sqs, dlq_arn: str) -> list[dict]:
    return sqs.list_message_move_tasks(SourceArn=dlq_arn, MaxResults=10)["Results"]


def _settle_newest(sqs, dlq_arn: str, budget_s: float = 240.0) -> dict:
    """The newest listed task once its status is terminal."""
    deadline = time.monotonic() + budget_s
    while True:
        tasks = sqs.list_message_move_tasks(SourceArn=dlq_arn)["Results"]
        if tasks and tasks[0]["Status"] in _FINAL:
            return tasks[0]
        if time.monotonic() > deadline:
            raise AssertionError(f"the move task never reached a terminal status: {tasks!r}")
        time.sleep(2)


def _quiesce(sqs, dlq_arn: str, budget_s: float = 90.0) -> None:
    """Cancel a move task still running on the DLQ and wait until none is active."""
    for t in _listed(sqs, dlq_arn):
        if t["Status"] == "RUNNING" and t.get("TaskHandle"):
            sqs.cancel_message_move_task(TaskHandle=t["TaskHandle"])
    deadline = time.monotonic() + budget_s
    while any(t["Status"] in ("RUNNING", "CANCELLING") for t in _listed(sqs, dlq_arn)):
        if time.monotonic() > deadline:
            raise AssertionError("a move task on the dead-letter queue stayed active")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """CancelMessageMoveTask refuses the handle of a task that already COMPLETED and leaves that task
    and its moved message as they were, while a RUNNING task's handle is cancelled.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/APIReference/API_CancelMessageMoveTask.html
    """
    sqs = ctx.client("sqs")
    dlq_url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-mvcancel-dlq-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=dlq_url), *_GONE))
    dlq_arn = _queue_arn(sqs, dlq_url)
    src_url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-mvcancel-src-"),
        Attributes={"RedrivePolicy": json.dumps({"deadLetterTargetArn": dlq_arn, "maxReceiveCount": 1})},
        tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=src_url), *_GONE))
    ctx.on_cleanup(lambda: _quiesce(sqs, dlq_arn))

    sqs.send_message(QueueUrl=src_url, MessageBody="moved-once")
    _fill_dlq(sqs, src_url, dlq_url, 1)
    done_handle = sqs.start_message_move_task(SourceArn=dlq_arn)["TaskHandle"]
    done = _settle_newest(sqs, dlq_arn)
    assert done["Status"] == "COMPLETED", f"the one-message move task ended {done['Status']!r}"

    got = _refusal(lambda: sqs.cancel_message_move_task(TaskHandle=done_handle))
    expected = ("InvalidParameterValue", "Only active tasks can be cancelled.")
    assert got == expected, f"cancelling a COMPLETED task answered {got!r}"

    # The refused cancel changed nothing: the task is still COMPLETED and the message stays moved.
    after = sqs.list_message_move_tasks(SourceArn=dlq_arn)["Results"]
    assert [(t["StartedTimestamp"], t["Status"]) for t in after] == [(done["StartedTimestamp"], "COMPLETED")], (
        f"after the refused cancel the newest task reads {after!r}"
    )
    got_back: list[dict] = []
    deadline = time.monotonic() + 60.0
    while not got_back and time.monotonic() < deadline:
        got_back = sqs.receive_message(QueueUrl=src_url, MaxNumberOfMessages=10, WaitTimeSeconds=2).get(
            "Messages", []
        )
    assert [m["Body"] for m in got_back] == ["moved-once"], (
        f"the source queue returned {[m['Body'] for m in got_back]!r}, expected the moved message; "
        f"the DLQ shows {_visible(sqs, dlq_url)} visible"
    )
    sqs.delete_message(QueueUrl=src_url, ReceiptHandle=got_back[0]["ReceiptHandle"])

    # Legal neighbour: a RUNNING task's handle is cancelled and the task settles CANCELLED.
    sqs.send_message_batch(
        QueueUrl=src_url,
        Entries=[{"Id": f"m{i}", "MessageBody": f"slow-{i}"} for i in range(_BATCH)],
    )
    _fill_dlq(sqs, src_url, dlq_url, _BATCH)
    running_handle = sqs.start_message_move_task(SourceArn=dlq_arn, MaxNumberOfMessagesPerSecond=1)[
        "TaskHandle"
    ]
    cancelled = sqs.cancel_message_move_task(TaskHandle=running_handle)
    moved = cancelled["ApproximateNumberOfMessagesMoved"]
    assert 0 <= moved < _BATCH, f"the cancel reported {moved!r} of {_BATCH} messages already moved"
    final = _settle_newest(sqs, dlq_arn)
    assert final["Status"] == "CANCELLED", f"the cancelled task settled {final['Status']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
