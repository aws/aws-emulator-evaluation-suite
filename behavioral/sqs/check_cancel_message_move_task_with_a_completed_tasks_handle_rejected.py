"""cancel-message-move-task-with-a-completed-tasks-handle-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cancel-message-move-task-with-a-completed-tasks-handle-rejected"
GROUP = "message-move"
SERVICES = ["sqs"]

_GONE = "AWS.SimpleQueueService.NonExistentQueue"
_LABEL = {"sim2real": "sqs-cancel-finished-move"}
_EARLY = [f"finished-move-{i}" for i in range(2)]
_LATE = [f"slow-move-{i}" for i in range(20)]
_SETTLED = {"COMPLETED", "CANCELLED", "FAILED"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(Code, Message) of the ClientError ``fn`` raises; a success raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"the cancel was accepted where a refusal was expected: {answer!r}")


def _wait(read, done, what: str, budget_s: float):
    """Read until ``done(value)`` holds; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    value = read()
    while not done(value):
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s}s; last read {value!r}")
        time.sleep(1)
        value = read()
    return value


def _queue(ctx, sqs, suffix: str) -> tuple[str, str]:
    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-behav-mvc-") + suffix,
                           tags=_LABEL)["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), _GONE))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    return url, arn


def _fill(sqs, url: str, bodies: list[str]) -> None:
    for start in range(0, len(bodies), 10):
        chunk = bodies[start:start + 10]
        out = sqs.send_message_batch(QueueUrl=url, Entries=[
            {"Id": str(i), "MessageBody": b} for i, b in enumerate(chunk)])
        assert not out.get("Failed"), f"seeding the dead-letter queue failed: {out['Failed']!r}"


def _depth(sqs, url: str) -> int:
    attrs = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["ApproximateNumberOfMessages"])
    return int(attrs["Attributes"]["ApproximateNumberOfMessages"])


def _bodies(sqs, url: str, budget_s: float, expect: int) -> list[str]:
    """Every body the queue hands out, hidden as it is read, until ``expect`` arrived or empty reads."""
    seen: list[str] = []
    deadline = time.monotonic() + budget_s
    empty = 0
    while len(seen) < expect and empty < 3 and time.monotonic() < deadline:
        got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2,
                                  VisibilityTimeout=600).get("Messages", [])
        empty = 0 if got else empty + 1
        seen.extend(m["Body"] for m in got)
    return seen


def _stop(sqs, dlq_arn: str, handle: str) -> None:
    """Cancel the move if it still runs, then wait until it settles so its queues can go."""
    task = (sqs.list_message_move_tasks(SourceArn=dlq_arn).get("Results") or [{}])[0]
    if task.get("TaskHandle") == handle and task.get("Status") == "RUNNING":
        sqs.cancel_message_move_task(TaskHandle=handle)
    deadline = time.monotonic() + 60
    while (sqs.list_message_move_tasks(SourceArn=dlq_arn).get("Results") or [{}])[0].get(
            "Status") not in _SETTLED:
        if time.monotonic() > deadline:
            raise AssertionError("the move task did not settle within 60s of its cancel")
        time.sleep(1)


@tags("axis:rejection", "cap:c4", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """A redrive task that has COMPLETED can no longer be cancelled: its handle is refused while a
    later RUNNING task on the same dead-letter queue keeps running, and that task's own handle
    still cancels it. Cancelling stops the move without returning moved messages."""
    sqs = ctx.client("sqs")
    dlq_url, dlq_arn = _queue(ctx, sqs, "-dlq")
    home_url, home_arn = _queue(ctx, sqs, "-home")
    sqs.set_queue_attributes(QueueUrl=home_url, Attributes={"RedrivePolicy": json.dumps(
        {"deadLetterTargetArn": dlq_arn, "maxReceiveCount": 3})})

    def newest() -> dict:
        found = sqs.list_message_move_tasks(SourceArn=dlq_arn).get("Results", [])
        return found[0] if found else {}

    _fill(sqs, dlq_url, _EARLY)
    _wait(lambda: _depth(sqs, dlq_url), lambda d: d == len(_EARLY), "seeding the first messages", 60)
    finished = sqs.start_message_move_task(SourceArn=dlq_arn, DestinationArn=home_arn)["TaskHandle"]
    first = _wait(newest, lambda t: t.get("Status") in _SETTLED, "the first move settling", 120)
    assert first.get("Status") == "COMPLETED", f"the first move did not complete: {first!r}"

    _fill(sqs, dlq_url, _LATE)
    _wait(lambda: _depth(sqs, dlq_url), lambda d: d >= len(_LATE), "seeding the later messages", 60)
    # One message per second keeps the second move RUNNING long enough to act on it.
    running = sqs.start_message_move_task(SourceArn=dlq_arn, DestinationArn=home_arn,
                                          MaxNumberOfMessagesPerSecond=1)["TaskHandle"]
    ctx.on_cleanup(lambda h=running: _stop(sqs, dlq_arn, h))
    live = _wait(newest, lambda t: t.get("MaxNumberOfMessagesPerSecond") == 1
                 and (t.get("Status") == "RUNNING" or t.get("Status") in _SETTLED),
                 "the second move listing", 60)
    assert (live.get("Status"), live.get("TaskHandle") == running) == ("RUNNING", True), (
        f"the second move must list as RUNNING under its own handle: {live!r}")

    got = _refusal(lambda: sqs.cancel_message_move_task(TaskHandle=finished))
    want = ("InvalidParameterValue", "Only active tasks can be cancelled.")
    assert got == want, f"cancelling the completed move: expected {want!r}, got {got!r}"

    after = newest()
    assert (after.get("Status"), after.get("TaskHandle") == running) == ("RUNNING", True), (
        f"the refused cancel must leave the later move RUNNING under its handle: {after!r}")

    sqs.cancel_message_move_task(TaskHandle=running)
    both = _wait(lambda: sqs.list_message_move_tasks(SourceArn=dlq_arn, MaxResults=10)["Results"],
                 lambda r: bool(r) and r[0].get("Status") in _SETTLED, "the cancel settling", 120)
    states = [t.get("Status") for t in both]
    assert states == ["CANCELLED", "COMPLETED"], (
        f"newest first, the moves must read CANCELLED then COMPLETED, got {states!r}")

    home = _bodies(sqs, home_url, 90, len(_EARLY) + len(_LATE))
    left = _bodies(sqs, dlq_url, 90, len(_EARLY) + len(_LATE) - len(home))
    assert sorted(home + left) == sorted(_EARLY + _LATE), (
        f"every message must sit in exactly one queue after the cancel: home {sorted(home)!r}, "
        f"dead-letter {sorted(left)!r}")
    assert set(left) & set(_LATE), (
        f"the cancel left none of the later messages unmoved, so it stopped nothing: {sorted(left)!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
