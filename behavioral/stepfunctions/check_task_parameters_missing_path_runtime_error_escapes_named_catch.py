"""task-parameters-missing-path-runtime-error-escapes-named-catch."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "task-parameters-missing-path-runtime-error-escapes-named-catch"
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
    name = ctx.unique_name("sim2real-sfn-rt-role-")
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
    name = ctx.unique_name("sim2real-sfn-rt-")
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
        task = sfn.get_activity_task(activityArn=activity, workerName="order-worker")
        if task.get("taskToken"):
            return task
        if time.monotonic() > deadline:
            raise AssertionError("no task was handed to the worker before its wait ran out")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A Task whose Parameters path is absent from its input fails the execution with States.Runtime
    before any work is scheduled, and a Catch naming States.Runtime does not catch it, while
    the same Catch list catches an error the worker reports and records Error and Cause.
    """
    sfn = ctx.client("stepfunctions", config=Config(read_timeout=75))
    role = _role(ctx)
    activity = sfn.create_activity(
        name=ctx.unique_name("sim2real-sfn-rt-act-"),
        tags=[{"key": "sim2real", "value": CHECK}],
    )["activityArn"]
    ctx.on_cleanup(_teardown(lambda: sfn.delete_activity(activityArn=activity),
                             "ActivityDoesNotExist"))
    definition = {
        "StartAt": "Work",
        "States": {
            "Work": {
                "Type": "Task",
                "Resource": activity,
                "Parameters": {"order.$": "$.order"},
                "TimeoutSeconds": 90,
                "Catch": [
                    {"ErrorEquals": ["States.Runtime"], "ResultPath": "$.caught",
                     "Next": "RuntimeCaught"},
                    {"ErrorEquals": ["Order.Refused"], "ResultPath": "$.caught",
                     "Next": "RefusalCaught"},
                ],
                "End": True,
            },
            "RuntimeCaught": {"Type": "Pass", "End": True},
            "RefusalCaught": {"Type": "Pass", "End": True},
        },
    }
    machine = _machine(ctx, sfn, role, definition)

    # Legal neighbour: the path resolves, the worker refuses, and the catcher runs.
    good = _start(ctx, sfn, machine, {"order": "pencils"})
    task = _claim(ctx, sfn, activity)
    assert json.loads(task["input"]) == {"order": "pencils"}, (
        f"the worker should receive the Parameters result, got {task['input']!r}"
    )
    sfn.send_task_failure(taskToken=task["taskToken"], error="Order.Refused",
                          cause="no stock left")
    done = _finish(ctx, sfn, good)
    assert done["status"] == "SUCCEEDED", (
        f"a caught worker error should end the execution SUCCEEDED, got {done['status']!r} "
        f"error={done.get('error')!r}"
    )
    expected = {"order": "pencils", "caught": {"Error": "Order.Refused", "Cause": "no stock left"}}
    assert json.loads(done["output"]) == expected, (
        f"the catcher should place Error and Cause at $.caught, got {done['output']!r}"
    )
    entered = [e["stateEnteredEventDetails"]["name"] for e in _history(sfn, good)
               if "stateEnteredEventDetails" in e]
    assert entered == ["Work", "RefusalCaught"], f"control entered {entered!r}"

    # The refused input: the path the Parameters field names is not in the input.
    bad = _start(ctx, sfn, machine, {"item": "pencils"})
    failed = _finish(ctx, sfn, bad)
    assert failed["status"] == "FAILED", (
        f"an unresolvable Parameters path should fail the execution, got {failed['status']!r} "
        f"output={failed.get('output')!r}"
    )
    assert failed.get("error") == "States.Runtime", (
        f"expected error 'States.Runtime', got {failed.get('error')!r}"
    )
    cause = failed.get("cause") or ""
    assert "'Work'" in cause and "'$.order'" in cause, (
        f"the cause should name the state and the missing path, got {cause!r}"
    )
    events = _history(sfn, bad)
    kinds = [e["type"] for e in events]
    assert "ActivityScheduled" not in kinds, (
        f"no work may be scheduled when Parameters cannot be built; history was {kinds!r}"
    )
    entered = [e["stateEnteredEventDetails"]["name"] for e in events
               if "stateEnteredEventDetails" in e]
    assert entered == ["Work"], (
        f"no catcher may run for States.Runtime, even one naming it; entered {entered!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
