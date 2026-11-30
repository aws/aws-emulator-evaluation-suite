"""task-heartbeat-timeout-retried-by-named-retrier-then-succeeds."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "task-heartbeat-timeout-retried-by-named-retrier-then-succeeds"
GROUP = "error-handling"
SERVICES = ["stepfunctions"]

_DONE = {"SUCCEEDED", "FAILED", "TIMED_OUT", "ABORTED"}
# DeleteStateMachine returns at once; the machine stays DELETING for a minute or more.
_DELETE_WAIT_S = 300


def _teardown(undo, *not_found: str):
    """A cleanup that tolerates only the resource's own not-found codes."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return go


def _budget(ctx, budget_s: float) -> float:
    """``budget_s`` bounded by the time the check has left, with a floor."""
    left = ctx.time_left()
    return budget_s if left is None else max(15.0, min(budget_s, left - 30.0))


def _role(ctx) -> str:
    """An execution role with no permissions: an activity Task needs none."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-sfn-hb-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _drop_machine(sfn, arn: str) -> None:
    """Delete the machine and wait until it is gone, so its role outlives it."""
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + _DELETE_WAIT_S
    pause = 2.0
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(
                f"the state machine was still present {_DELETE_WAIT_S} s after DeleteStateMachine"
            )
        time.sleep(pause)
        pause = min(pause * 2, 10.0)


def _machine(ctx, sfn, role: str, definition: dict) -> str:
    """CreateStateMachine, retrying only while the new role is not yet assumable."""
    name = ctx.unique_name("sim2real-sfn-hb-")
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role,
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
            continue
        ctx.on_cleanup(lambda a=arn: _drop_machine(sfn, a))
        return arn
    raise AssertionError("unreachable")


def _stop(sfn, arn: str) -> None:
    if sfn.describe_execution(executionArn=arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=arn)


def _start(ctx, sfn, machine: str, payload: dict) -> str:
    arn = sfn.start_execution(stateMachineArn=machine, input=json.dumps(payload))["executionArn"]
    ctx.on_cleanup(_teardown(lambda a=arn: _stop(sfn, a), "ExecutionDoesNotExist"))
    return arn


def _finish(ctx, sfn, arn: str) -> dict:
    deadline = time.monotonic() + _budget(ctx, budget_s=120.0)
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] in _DONE:
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still {desc['status']!r} when its wait ran out")
        time.sleep(1)


def _history(sfn, arn: str) -> list:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=arn)
    return [e for page in pages for e in page["events"]]


def _claim(ctx, sfn, activity: str) -> dict:
    """The next task scheduled on ``activity``; GetActivityTask long-polls, so few calls."""
    deadline = time.monotonic() + _budget(ctx, budget_s=150.0)
    while True:
        task = sfn.get_activity_task(activityArn=activity, workerName="report-worker")
        if task.get("taskToken"):
            return task
        if time.monotonic() > deadline:
            raise AssertionError("no task was handed to the worker before its wait ran out")


def _count(events: list, kind: str) -> int:
    return sum(1 for e in events if e["type"] == kind)


def _error(fn) -> tuple:
    """(code, message) of the refusal ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it returned {result!r}")


# timing:real-time — workflow: 5 s https://docs.aws.amazon.com/step-functions/latest/dg/state-task.html
@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data", "timing:real-time")
def run(ctx) -> None:
    """A lapsed heartbeat is retried by a Retry naming only States.HeartbeatTimeout: the work is
    scheduled again, the second attempt's result ends the execution, and the abandoned attempt's
    token can no longer report success.
    """
    sfn = ctx.client("stepfunctions", config=Config(read_timeout=75))
    role = _role(ctx)
    activity = sfn.create_activity(
        name=ctx.unique_name("sim2real-sfn-hb-act-"),
        tags=[{"key": "sim2real", "value": CHECK}],
    )["activityArn"]
    ctx.on_cleanup(_teardown(lambda: sfn.delete_activity(activityArn=activity),
                             "ActivityDoesNotExist"))
    definition = {
        "StartAt": "Report",
        "States": {
            "Report": {
                "Type": "Task",
                "Resource": activity,
                "HeartbeatSeconds": 5,
                "TimeoutSeconds": 120,
                "Retry": [{"ErrorEquals": ["States.HeartbeatTimeout"], "IntervalSeconds": 1,
                           "MaxAttempts": 1, "BackoffRate": 1.0}],
                "End": True,
            },
        },
    }
    machine = _machine(ctx, sfn, role, definition)
    execution = _start(ctx, sfn, machine, {"report": "weekly"})

    first = _claim(ctx, sfn, activity)
    # The first attempt is abandoned: no heartbeat is sent, so its heartbeat clock lapses.
    second = _claim(ctx, sfn, activity)
    assert json.loads(first["input"]) == json.loads(second["input"]) == {"report": "weekly"}, (
        f"both attempts should receive the state input, got {first['input']!r} and "
        f"{second['input']!r}"
    )
    assert first["taskToken"] != second["taskToken"], "the retry should carry a new task token"

    code, message = _error(lambda: sfn.send_task_success(
        taskToken=first["taskToken"], output=json.dumps({"attempt": 1})))
    # The refusal quotes the ARN of the activity this check created, read back at run time.
    assert code == "TaskTimedOut", f"expected TaskTimedOut, got {code!r}: {message!r}"
    assert message == f"Task Timed Out: '{activity}'", (
        f"the timed-out attempt's token should be refused as timed out, got {message!r}"
    )
    sfn.send_task_success(taskToken=second["taskToken"], output=json.dumps({"attempt": 2}))

    done = _finish(ctx, sfn, execution)
    assert done["status"] == "SUCCEEDED", (
        f"the retried attempt should end the execution SUCCEEDED, got {done['status']!r} "
        f"error={done.get('error')!r} cause={done.get('cause')!r}"
    )
    assert json.loads(done["output"]) == {"attempt": 2}, (
        f"the output should be the second attempt's result, got {done['output']!r}"
    )
    events = _history(sfn, execution)
    assert _count(events, "ActivityTimedOut") == 1, (
        f"only the abandoned attempt should time out; history {[e['type'] for e in events]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
