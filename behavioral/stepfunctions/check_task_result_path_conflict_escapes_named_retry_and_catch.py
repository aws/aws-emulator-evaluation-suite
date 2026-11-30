"""task-result-path-conflict-escapes-named-retry-and-catch."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "task-result-path-conflict-escapes-named-retry-and-catch"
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
    name = ctx.unique_name("sim2real-sfn-rp-role-")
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
    name = ctx.unique_name("sim2real-sfn-rp-")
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
        task = sfn.get_activity_task(activityArn=activity, workerName="ledger-worker")
        if task.get("taskToken"):
            return task
        if time.monotonic() > deadline:
            raise AssertionError("no task was handed to the worker before its wait ran out")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A Task result that its ResultPath cannot place in the input fails the execution with
    States.ReferencePathConflict after one attempt: neither a retrier nor a catcher naming it or
    States.ResultPathMatchFailure applies, while the same retrier retries a worker error.
    """
    sfn = ctx.client("stepfunctions", config=Config(read_timeout=75))
    role = _role(ctx)
    activity = sfn.create_activity(
        name=ctx.unique_name("sim2real-sfn-rp-act-"),
        tags=[{"key": "sim2real", "value": CHECK}],
    )["activityArn"]
    ctx.on_cleanup(_teardown(lambda: sfn.delete_activity(activityArn=activity),
                             "ActivityDoesNotExist"))
    path_errors = ["States.ResultPathMatchFailure", "States.ReferencePathConflict"]
    definition = {
        "StartAt": "Post",
        "States": {
            "Post": {
                "Type": "Task",
                "Resource": activity,
                "ResultPath": "$.slot.entry",
                "TimeoutSeconds": 90,
                "Retry": [{"ErrorEquals": ["Ledger.Busy", *path_errors], "IntervalSeconds": 1,
                           "MaxAttempts": 1, "BackoffRate": 1.0}],
                "Catch": [{"ErrorEquals": path_errors, "ResultPath": None, "Next": "Recovered"}],
                "End": True,
            },
            "Recovered": {"Type": "Pass", "End": True},
        },
    }
    machine = _machine(ctx, sfn, role, definition)

    # Legal neighbour: $.slot is an object, so the result fits; the worker's error is retried.
    good = _start(ctx, sfn, machine, {"slot": {}})
    busy = _claim(ctx, sfn, activity)
    sfn.send_task_failure(taskToken=busy["taskToken"], error="Ledger.Busy", cause="locked")
    retried = _claim(ctx, sfn, activity)
    sfn.send_task_success(taskToken=retried["taskToken"], output=json.dumps({"row": 41}))
    done = _finish(ctx, sfn, good)
    assert done["status"] == "SUCCEEDED", (
        f"a retried worker error should end SUCCEEDED, got {done['status']!r} "
        f"error={done.get('error')!r} cause={done.get('cause')!r}"
    )
    assert json.loads(done["output"]) == {"slot": {"entry": {"row": 41}}}, (
        f"the result should land at $.slot.entry, got {done['output']!r}"
    )
    assert retried["taskToken"] != busy["taskToken"], (
        "the retrier should hand the work out again under a new task token after Ledger.Busy"
    )

    # The conflicting input: $.slot is a string, so $.slot.entry cannot be written.
    bad = _start(ctx, sfn, machine, {"slot": "closed"})
    only = _claim(ctx, sfn, activity)
    sfn.send_task_success(taskToken=only["taskToken"], output=json.dumps({"row": 42}))
    failed = _finish(ctx, sfn, bad)
    assert failed["status"] == "FAILED", (
        f"a ResultPath that cannot be applied should fail the execution, got "
        f"{failed['status']!r} output={failed.get('output')!r}"
    )
    assert failed.get("error") == "States.ReferencePathConflict", (
        f"expected error 'States.ReferencePathConflict', got {failed.get('error')!r} "
        f"cause={failed.get('cause')!r}"
    )
    assert (failed.get("cause") or "").startswith('Unable to apply step "entry" to input'), (
        f"the cause should say the step \"entry\" could not be applied, got "
        f"{failed.get('cause')!r}"
    )
    events = _history(sfn, bad)
    kinds = [e["type"] for e in events]
    assert "ActivitySucceeded" in kinds, f"the worker's result should be recorded; history {kinds!r}"
    after = kinds[kinds.index("ActivitySucceeded") + 1:]
    assert "ActivityScheduled" not in after, (
        f"the conflict should not hand the work out again; history was {kinds!r}"
    )
    entered = [e["stateEnteredEventDetails"]["name"] for e in events
               if "stateEnteredEventDetails" in e]
    assert entered == ["Post"], f"no catcher may run for the conflict; entered {entered!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
