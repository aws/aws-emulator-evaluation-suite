"""parallel-lane-reported-data-limit-exceeded-caught-by-parallel-catch-naming-it."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "parallel-lane-reported-data-limit-exceeded-caught-by-parallel-catch-naming-it"
GROUP = "error_handling"
SERVICES = ["stepfunctions"]

# DeleteStateMachine returns at once; the machine reads DELETING for a minute or more.
_DELETE_WAIT_S = 600.0
_FINAL = {"SUCCEEDED", "FAILED", "TIMED_OUT", "ABORTED"}
_NAMED = "States.DataLimitExceeded"


def _lane(name: str) -> dict:
    return {"StartAt": f"Load{name}", "States": {f"Load{name}": {
        "Type": "Task", "Resource": "__ACTIVITY__", "TimeoutSeconds": 120,
        "Parameters": {"lane": name, "job.$": "$.job"}, "End": True}}}


_DEFINITION = {
    "StartAt": "Fan",
    "States": {
        "Fan": {
            "Type": "Parallel",
            "Branches": [_lane("A"), _lane("B")],
            "ResultPath": "$.lanes",
            "Catch": [{"ErrorEquals": [_NAMED], "ResultPath": "$.oversize", "Next": "Shrink"}],
            "Next": "Joined",
        },
        "Shrink": {"Type": "Pass", "End": True},
        "Joined": {"Type": "Pass", "End": True},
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
    name = ctx.unique_name("sim2real-lane-role-")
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
    name = ctx.unique_name("sim2real-lane-sm-")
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

def _claim_lanes(ctx, sfn, activity: str, job: int) -> dict:
    """Long-poll until both lanes of ``job`` have handed the worker a task; lane -> token."""
    tokens: dict = {}
    deadline = time.monotonic() + _wait_s(ctx, 150.0)
    while len(tokens) < 2:
        task = sfn.get_activity_task(activityArn=activity, workerName="lane-worker")
        if task.get("taskToken"):
            got = json.loads(task["input"])
            assert got.get("job") == job and got.get("lane") in ("A", "B"), (
                f"the worker was handed {got!r} while job {job} was running")
            tokens[got["lane"]] = task["taskToken"]
        elif time.monotonic() > deadline:
            raise AssertionError(f"job {job}: lanes {sorted(tokens)!r} reached the worker")
    return tokens


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Parallel branch whose worker reports States.DataLimitExceeded fails the branch, and the
    Parallel's Catch naming that error records it at its ResultPath; an error name the Catch does
    not list fails the execution, and two completed branches join into the result array.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/state-parallel.html
    """
    sfn = ctx.client("stepfunctions", config=Config(read_timeout=75))
    role_arn = _execution_role(ctx)
    activity = sfn.create_activity(name=ctx.unique_name("sim2real-lane-act-"),
                                   tags=[{"key": "sim2real", "value": CHECK}])["activityArn"]
    ctx.on_cleanup(_unless_gone(lambda: sfn.delete_activity(activityArn=activity),
                                "ActivityDoesNotExist"))
    definition = json.loads(json.dumps(_DEFINITION).replace("__ACTIVITY__", activity))
    machine = _create_machine(ctx, sfn, definition, role_arn)

    joined = _begin(ctx, sfn, machine, {"job": 1})
    lanes = _claim_lanes(ctx, sfn, activity, 1)
    sfn.send_task_success(taskToken=lanes["A"], output=json.dumps({"rows": 3}))
    sfn.send_task_success(taskToken=lanes["B"], output=json.dumps({"rows": 4}))
    joined_desc = _settle(ctx, sfn, joined)
    assert joined_desc["status"] == "SUCCEEDED", (
        f"two completed lanes should join, got {joined_desc['status']!r} "
        f"error={joined_desc.get('error')!r}")
    assert json.loads(joined_desc["output"]) == {"job": 1, "lanes": [{"rows": 3}, {"rows": 4}]}, (
        f"the joined result was {joined_desc['output']!r}")

    caught = _begin(ctx, sfn, machine, {"job": 2})
    lanes = _claim_lanes(ctx, sfn, activity, 2)
    sfn.send_task_success(taskToken=lanes["A"], output=json.dumps({"rows": 5}))
    sfn.send_task_failure(taskToken=lanes["B"], error=_NAMED, cause="lane B result too large")
    caught_desc = _settle(ctx, sfn, caught)
    assert caught_desc["status"] == "SUCCEEDED", (
        f"the Parallel's Catch naming {_NAMED} should take the lane's error, got "
        f"{caught_desc['status']!r} error={caught_desc.get('error')!r}")
    assert json.loads(caught_desc["output"]) == {
        "job": 2, "oversize": {"Error": _NAMED, "Cause": "lane B result too large"}}, (
        f"the catcher's ResultPath held {caught_desc['output']!r}")
    events = _events(sfn, caught)
    entered = _entered(events)
    assert "Shrink" in entered and "Joined" not in entered, f"states entered were {entered!r}"
    kinds = [e["type"] for e in events]
    assert "ParallelStateFailed" in kinds, f"the Parallel state never failed; events {kinds!r}"

    missed = _begin(ctx, sfn, machine, {"job": 3})
    lanes = _claim_lanes(ctx, sfn, activity, 3)
    sfn.send_task_success(taskToken=lanes["A"], output=json.dumps({"rows": 6}))
    sfn.send_task_failure(taskToken=lanes["B"], error="Lane.Jammed", cause="lane B is jammed")
    missed_desc = _settle(ctx, sfn, missed)
    assert missed_desc["status"] == "FAILED", (
        f"an error the Catch does not name should fail the execution, got "
        f"{missed_desc['status']!r} output={missed_desc.get('output')!r}")
    assert (missed_desc.get("error"), missed_desc.get("cause")) == (
        "Lane.Jammed", "lane B is jammed"), (
        f"the execution failed with {missed_desc.get('error')!r}: {missed_desc.get('cause')!r}")
    entered = _entered(_events(sfn, missed))
    assert not {"Shrink", "Joined"} & set(entered), f"states entered were {entered!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
