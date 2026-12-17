"""activity-reported-result-path-match-failure-caught-by-catch-naming-it."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "activity-reported-result-path-match-failure-caught-by-catch-naming-it"
GROUP = "error_handling"
SERVICES = ["stepfunctions"]

# DeleteStateMachine returns at once; the machine reads DELETING for a minute or more.
_DELETE_WAIT_S = 600.0
_FINAL = {"SUCCEEDED", "FAILED", "TIMED_OUT", "ABORTED"}
_NAMED = "States.ResultPathMatchFailure"
_DEFINITION = {
    "StartAt": "Post",
    "States": {
        "Post": {
            "Type": "Task",
            "Resource": "__ACTIVITY__",
            "TimeoutSeconds": 120,
            "ResultPath": "$.posted",
            "Catch": [{"ErrorEquals": [_NAMED], "ResultPath": "$.mismatch", "Next": "Reconcile"}],
            "Next": "Posted",
        },
        "Reconcile": {"Type": "Pass", "End": True},
        "Posted": {"Type": "Pass", "End": True},
    },
}


def _unless_gone(undo, *gone: str):
    """Run ``undo``; only the resource's own not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _wait_s(ctx, want: float, reserve: float = 45.0) -> float:
    """``want`` seconds, cut to what is left of the running budget minus ``reserve``."""
    left = ctx.time_left()
    return want if left is None else max(10.0, min(want, left - reserve))


def _execution_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-rpmf-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_unless_gone(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _remove_machine(ctx, sfn, arn: str) -> None:
    """Delete the machine, then read until it is gone so its role outlives it."""
    started = time.monotonic()
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + _wait_s(ctx, _DELETE_WAIT_S, reserve=5.0)
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(
                f"the state machine still read back {time.monotonic() - started:.0f} s after its delete")
        time.sleep(2)


def _create_machine(ctx, sfn, definition: dict, role_arn: str) -> str:
    name = ctx.unique_name("sim2real-rpmf-sm-")
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}])["stateMachineArn"]
            break
        except ClientError as exc:
            # A just-created role can be refused until IAM propagates it.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_unless_gone(lambda: _remove_machine(ctx, sfn, arn),
                                "StateMachineDoesNotExist"))
    return arn


def _halt(sfn, arn: str) -> None:
    if sfn.describe_execution(executionArn=arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=arn)


def _begin(ctx, sfn, machine: str, payload: dict) -> str:
    arn = sfn.start_execution(stateMachineArn=machine, input=json.dumps(payload))["executionArn"]
    ctx.on_cleanup(_unless_gone(lambda a=arn: _halt(sfn, a), "ExecutionDoesNotExist"))
    return arn


def _take_task(ctx, sfn, activity: str, expect: dict) -> str:
    """Long-poll the activity for the task whose input is ``expect``; return its token."""
    deadline = time.monotonic() + _wait_s(ctx, 150.0)
    while True:
        task = sfn.get_activity_task(activityArn=activity, workerName="ledger-worker")
        if task.get("taskToken"):
            got = json.loads(task["input"])
            assert got == expect, f"the worker was handed input {got!r}, expected {expect!r}"
            return task["taskToken"]
        if time.monotonic() > deadline:
            raise AssertionError(f"no task reached the worker for input {expect!r}")


def _settle(ctx, sfn, arn: str) -> dict:
    deadline = time.monotonic() + _wait_s(ctx, 120.0)
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] in _FINAL:
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still {desc['status']!r} when the wait ran out")
        time.sleep(1)


def _events(sfn, arn: str) -> list:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=arn)
    return [e for page in pages for e in page["events"]]


def _entered(events: list) -> list:
    return [e["stateEnteredEventDetails"]["name"] for e in events
            if "stateEnteredEventDetails" in e]

@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A worker reporting States.ResultPathMatchFailure from a Task is caught by the Catch naming
    it, which records that Error and Cause at its ResultPath; an error name the Catch does not
    list fails the execution with that name, and a worker result lands at the ResultPath.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
    Reference: https://docs.aws.amazon.com/step-functions/latest/APIReference/API_SendTaskFailure.html
    """
    sfn = ctx.client("stepfunctions", config=Config(read_timeout=75))
    role_arn = _execution_role(ctx)
    activity = sfn.create_activity(name=ctx.unique_name("sim2real-rpmf-act-"),
                                   tags=[{"key": "sim2real", "value": CHECK}])["activityArn"]
    ctx.on_cleanup(_unless_gone(lambda: sfn.delete_activity(activityArn=activity),
                                "ActivityDoesNotExist"))
    definition = json.loads(json.dumps(_DEFINITION))
    definition["States"]["Post"]["Resource"] = activity
    machine = _create_machine(ctx, sfn, definition, role_arn)

    posted = _begin(ctx, sfn, machine, {"entry": 1})
    token = _take_task(ctx, sfn, activity, {"entry": 1})
    sfn.send_task_success(taskToken=token, output=json.dumps({"row": 11}))
    posted_desc = _settle(ctx, sfn, posted)
    assert posted_desc["status"] == "SUCCEEDED", (
        f"a worker result should complete the Task, got {posted_desc['status']!r} "
        f"error={posted_desc.get('error')!r}")
    assert json.loads(posted_desc["output"]) == {"entry": 1, "posted": {"row": 11}}, (
        f"the result should sit at $.posted, got {posted_desc['output']!r}")

    caught = _begin(ctx, sfn, machine, {"entry": 2})
    token = _take_task(ctx, sfn, activity, {"entry": 2})
    sfn.send_task_failure(taskToken=token, error=_NAMED, cause="ledger row would not fit")
    caught_desc = _settle(ctx, sfn, caught)
    assert caught_desc["status"] == "SUCCEEDED", (
        f"the Catch naming {_NAMED} should take the reported error, got "
        f"{caught_desc['status']!r} error={caught_desc.get('error')!r}")
    assert json.loads(caught_desc["output"]) == {
        "entry": 2, "mismatch": {"Error": _NAMED, "Cause": "ledger row would not fit"}}, (
        f"the catcher's ResultPath held {caught_desc['output']!r}")
    entered = _entered(_events(sfn, caught))
    assert entered == ["Post", "Reconcile"], f"states entered were {entered!r}"

    missed = _begin(ctx, sfn, machine, {"entry": 3})
    token = _take_task(ctx, sfn, activity, {"entry": 3})
    sfn.send_task_failure(taskToken=token, error="Ledger.Closed", cause="books are closed")
    missed_desc = _settle(ctx, sfn, missed)
    assert missed_desc["status"] == "FAILED", (
        f"an error the Catch does not name should fail the execution, got "
        f"{missed_desc['status']!r} output={missed_desc.get('output')!r}")
    assert (missed_desc.get("error"), missed_desc.get("cause")) == (
        "Ledger.Closed", "books are closed"), (
        f"the execution failed with {missed_desc.get('error')!r}: {missed_desc.get('cause')!r}")
    entered = _entered(_events(sfn, missed))
    assert entered == ["Post"], f"only Post may run when the Catch does not match; {entered!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
