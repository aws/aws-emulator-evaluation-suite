"""activity-failure-named-lambda-unknown-retried-then-succeeds."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "activity-failure-named-lambda-unknown-retried-then-succeeds"
GROUP = "error_handling"
SERVICES = ["stepfunctions"]

_RETRIED = "Lambda.Unknown"
_NOT_RETRIED = "Lambda.ServiceException"
_FIRST_CAUSE = "worker process exited before returning a result"
_OTHER_CAUSE = "the invoke service answered with an internal fault"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _left(ctx, cap: float, floor: float = 15.0) -> float:
    """Seconds a wait may take: ``cap``, cut to what the runner leaves, never below ``floor``."""
    remaining = ctx.time_left()
    if remaining is None:
        return cap
    return max(floor, min(cap, remaining - 30.0))


def _make_role(ctx) -> tuple[str, str]:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-sfnretry-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "states.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return name, arn


def _gone_machine(sfn, arn: str, budget_s: float) -> None:
    """Delete the machine and read until it is gone, so the role outlives it."""
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine still readable {budget_s:.0f}s after its delete")
        time.sleep(2.0)


def _make_machine(ctx, sfn, role_arn: str, definition: dict) -> str:
    """Create a STANDARD machine, retrying only while the new role's trust propagates."""
    name = ctx.unique_name("sim2real-sfnretry-")
    delay = 2.0
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn,
                type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 1.5, 10.0)
            continue
        ctx.on_cleanup(lambda a=arn: _gone_machine(sfn, a, _left(ctx, 90.0)))
        return arn
    raise AssertionError("unreachable")


def _claim(worker, activity_arn: str) -> dict:
    """One long-poll for the activity's next task; an empty token means none came."""
    got = worker.get_activity_task(activityArn=activity_arn, workerName="retry-worker")
    assert got.get("taskToken"), f"GetActivityTask returned no task within its long poll: {got!r}"
    return got


def _finish(sfn, exec_arn: str, budget_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        desc = sfn.describe_execution(executionArn=exec_arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING after {budget_s}s")
        time.sleep(1.0)


def _history(sfn, exec_arn: str) -> list[dict]:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=exec_arn)
    return [e for page in pages for e in page["events"]]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Retry whose ErrorEquals names Lambda.Unknown reschedules a Task that fails with it,
    and the next attempt's success completes the execution; a sibling error it does not name
    fails the execution on the first attempt.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
    """
    sfn = ctx.client("stepfunctions")
    worker = ctx.client("stepfunctions", config=Config(read_timeout=75, retries={"max_attempts": 2}))
    _, role_arn = _make_role(ctx)

    activity_arn = sfn.create_activity(
        name=ctx.unique_name("sim2real-sfnretry-act-"), tags=[{"key": "sim2real", "value": CHECK}],
    )["activityArn"]
    ctx.on_cleanup(_teardown(lambda: sfn.delete_activity(activityArn=activity_arn),
                             "ActivityDoesNotExist"))

    definition = {
        "StartAt": "Work",
        "States": {
            "Work": {
                "Type": "Task",
                "Resource": activity_arn,
                "TimeoutSeconds": 240,
                "Retry": [{
                    "ErrorEquals": [_RETRIED],
                    "IntervalSeconds": 1,
                    "MaxAttempts": 2,
                    "BackoffRate": 1.0,
                }],
                "End": True,
            }
        },
    }
    machine = _make_machine(ctx, sfn, role_arn, definition)

    # The named error: the first attempt fails, the retry's attempt succeeds.
    retried = sfn.start_execution(stateMachineArn=machine, input=json.dumps({"job": "a"}))
    retried_arn = retried["executionArn"]
    ctx.on_cleanup(_teardown(lambda: sfn.stop_execution(executionArn=retried_arn),
                             "ExecutionDoesNotExist"))
    first = _claim(worker, activity_arn)
    assert json.loads(first["input"]) == {"job": "a"}, f"first attempt input {first['input']!r}"
    sfn.send_task_failure(taskToken=first["taskToken"], error=_RETRIED, cause=_FIRST_CAUSE)
    second = _claim(worker, activity_arn)
    assert json.loads(second["input"]) == {"job": "a"}, (
        f"the retried attempt must receive the same state input; got {second['input']!r}"
    )
    sfn.send_task_success(taskToken=second["taskToken"], output=json.dumps({"attempt": 2}))
    done = _finish(sfn, retried_arn, _left(ctx, 120.0))
    assert done["status"] == "SUCCEEDED", (
        f"a {_RETRIED} failure matched by the Retry must not end the execution; got "
        f"{done['status']!r} error={done.get('error')!r} cause={done.get('cause')!r}"
    )
    assert json.loads(done["output"]) == {"attempt": 2}, (
        f"the execution output must be the retried attempt's result; got {done.get('output')!r}"
    )
    events = _history(sfn, retried_arn)
    scheduled = [e for e in events if e["type"] == "ActivityScheduled"]
    failed = [e["activityFailedEventDetails"] for e in events if e["type"] == "ActivityFailed"]
    assert len(scheduled) == 2, (
        f"one failure and one retry schedule the activity twice; history shows {len(scheduled)}"
    )
    assert failed == [{"error": _RETRIED, "cause": _FIRST_CAUSE}], (
        f"the history must record the one failed attempt with its error and cause; got {failed!r}"
    )

    # The neighbour: a Lambda error the Retry does not name fails the execution at once.
    plain = sfn.start_execution(stateMachineArn=machine, input=json.dumps({"job": "b"}))
    plain_arn = plain["executionArn"]
    ctx.on_cleanup(_teardown(lambda: sfn.stop_execution(executionArn=plain_arn),
                             "ExecutionDoesNotExist"))
    only = _claim(worker, activity_arn)
    sfn.send_task_failure(taskToken=only["taskToken"], error=_NOT_RETRIED, cause=_OTHER_CAUSE)
    ended = _finish(sfn, plain_arn, _left(ctx, 120.0))
    assert (ended["status"], ended.get("error"), ended.get("cause")) == (
        "FAILED", _NOT_RETRIED, _OTHER_CAUSE
    ), (
        f"an error no retrier names must fail the execution with that error and cause; got "
        f"{ended['status']!r} {ended.get('error')!r} {ended.get('cause')!r}"
    )
    plain_scheduled = [e for e in _history(sfn, plain_arn) if e["type"] == "ActivityScheduled"]
    assert len(plain_scheduled) == 1, (
        f"an unmatched error must not be retried; the activity was scheduled "
        f"{len(plain_scheduled)} times"
    )
    _gone_machine(sfn, machine, _left(ctx, 240.0, floor=60.0))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
