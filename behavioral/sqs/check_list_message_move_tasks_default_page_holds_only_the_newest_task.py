"""list-message-move-tasks-default-page-holds-only-the-newest-task."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-message-move-tasks-default-page-holds-only-the-newest-task"
GROUP = "message-move"
SERVICES = ["sqs"]

_GONE = "AWS.SimpleQueueService.NonExistentQueue"
_LABEL = {"sim2real": "sqs-move-task-listing"}
_SETTLED = {"COMPLETED", "CANCELLED", "FAILED"}
# Each move runs at its own rate, so a listed entry names its task.
_MOVES = [(5, [f"older-move-{i}" for i in range(2)]), (7, [f"newer-move-{i}" for i in range(3)])]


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


def _until(read, done, what: str, budget_s: float):
    """Read until ``done(value)`` holds; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    value = read()
    while not done(value):
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s}s; last read {value!r}")
        time.sleep(1)
        value = read()
    return value


def _make_queue(ctx, sqs, suffix: str) -> tuple[str, str]:
    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-behav-mvl-") + suffix,
                           tags=_LABEL)["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), _GONE))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    return url, arn


def _visible(sqs, url: str) -> int:
    attrs = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["ApproximateNumberOfMessages"])
    return int(attrs["Attributes"]["ApproximateNumberOfMessages"])


def _summary(entry: dict) -> tuple:
    return (entry.get("Status"), entry.get("MaxNumberOfMessagesPerSecond"),
            entry.get("SourceArn"), entry.get("DestinationArn"), "TaskHandle" in entry)


def _hide_all(sqs, url: str, expect: int, budget_s: float) -> list[str]:
    """Bodies received, each hidden on arrival, until ``expect`` arrived or three empty reads."""
    seen: list[str] = []
    deadline = time.monotonic() + budget_s
    empty = 0
    while len(seen) < expect and empty < 3 and time.monotonic() < deadline:
        got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2,
                                  VisibilityTimeout=600).get("Messages", [])
        empty = 0 if got else empty + 1
        seen.extend(m["Body"] for m in got)
    return seen


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "dp:api", "plane:control",
      "plane:data")
def run(ctx) -> None:
    """ListMessageMoveTasks with no MaxResults lists only the newest move; MaxResults=10 lists every
    move newest first, each with its own rate and, once finished, no TaskHandle.
    Redriving loses and duplicates no message."""
    sqs = ctx.client("sqs")
    dlq_url, dlq_arn = _make_queue(ctx, sqs, "-dlq")
    home_url, home_arn = _make_queue(ctx, sqs, "-home")
    sqs.set_queue_attributes(QueueUrl=home_url, Attributes={"RedrivePolicy": json.dumps(
        {"deadLetterTargetArn": dlq_arn, "maxReceiveCount": 2})})

    fresh = sqs.list_message_move_tasks(SourceArn=dlq_arn)
    assert not fresh.get("Results"), f"a queue never redriven must list no moves: {fresh.get('Results')!r}"

    for rate, bodies in _MOVES:
        out = sqs.send_message_batch(QueueUrl=dlq_url, Entries=[
            {"Id": str(i), "MessageBody": b} for i, b in enumerate(bodies)])
        assert not out.get("Failed"), f"seeding the dead-letter queue failed: {out['Failed']!r}"
        _until(lambda: _visible(sqs, dlq_url), lambda n, k=len(bodies): n >= k,
               f"{len(bodies)} messages becoming visible", 60)
        sqs.start_message_move_task(SourceArn=dlq_arn, DestinationArn=home_arn,
                                    MaxNumberOfMessagesPerSecond=rate)
        _until(lambda: (sqs.list_message_move_tasks(SourceArn=dlq_arn)["Results"] or [{}])[0],
               lambda t, r=rate: t.get("MaxNumberOfMessagesPerSecond") == r
               and t.get("Status") in _SETTLED, f"the move at rate {rate} settling", 120)

    page = sqs.list_message_move_tasks(SourceArn=dlq_arn)["Results"]
    want = [("COMPLETED", rate, dlq_arn, home_arn, False) for rate, _ in reversed(_MOVES)]
    assert [_summary(t) for t in page] == want[:1], (
        f"the default page must hold only the newest move {want[:1]!r}, got "
        f"{[_summary(t) for t in page]!r}")

    full = sqs.list_message_move_tasks(SourceArn=dlq_arn, MaxResults=10)["Results"]
    assert [_summary(t) for t in full] == want, (
        f"MaxResults=10 must list both moves newest first as {want!r}, got "
        f"{[_summary(t) for t in full]!r}")
    stamps = [t.get("StartedTimestamp") for t in full]
    assert all(isinstance(s, int) for s in stamps) and stamps[0] >= stamps[1], (
        f"the listed moves must carry start times newest first, got {stamps!r}")

    expected = sorted(b for _, bodies in _MOVES for b in bodies)
    home = _hide_all(sqs, home_url, len(expected), 60)
    left = _hide_all(sqs, dlq_url, len(expected) - len(home), 30)
    assert home, f"no redriven message reached the destination; dead-letter queue holds {left!r}"
    assert sorted(home + left) == expected, (
        f"every message must sit in exactly one queue after the moves: destination "
        f"{sorted(home)!r}, dead-letter {sorted(left)!r}")

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
