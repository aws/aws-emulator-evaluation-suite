"""parallel-branch-intrinsic-failure-surfaces-as-states-runtime-uncaught."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "parallel-branch-intrinsic-failure-surfaces-as-states-runtime-uncaught"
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
    """An execution role with no permissions: Pass, Choice and Fail states need none."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-sfn-intr-role-")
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
    name = ctx.unique_name("sim2real-sfn-intr-")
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


def _entered(sfn, arn: str) -> list:
    return [e["stateEnteredEventDetails"]["name"] for e in _history(sfn, arn)
            if "stateEnteredEventDetails" in e]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """An intrinsic function that cannot evaluate inside a Parallel branch fails the execution as
    States.Runtime: no Parallel catcher runs, one naming States.IntrinsicFailure included, while
    a branch Fail state is caught by the same Catch list.
    """
    sfn = ctx.client("stepfunctions")
    role = _role(ctx)
    branch = {
        "StartAt": "Route",
        "States": {
            "Route": {
                "Type": "Choice",
                "Choices": [{"Variable": "$.mode", "StringEquals": "fail", "Next": "Broken"}],
                "Default": "Decode",
            },
            "Broken": {"Type": "Fail", "Error": "Branch.Broken", "Cause": "declared failure"},
            "Decode": {
                "Type": "Pass",
                "Parameters": {"doc.$": "States.StringToJson($.raw)"},
                "End": True,
            },
        },
    }
    definition = {
        "StartAt": "Fan",
        "States": {
            "Fan": {
                "Type": "Parallel",
                "Branches": [branch],
                "Catch": [
                    {"ErrorEquals": ["States.IntrinsicFailure"], "ResultPath": "$.caught",
                     "Next": "IntrinsicCaught"},
                    {"ErrorEquals": ["States.Runtime"], "ResultPath": "$.caught",
                     "Next": "RuntimeCaught"},
                    {"ErrorEquals": ["States.ALL"], "ResultPath": "$.caught",
                     "Next": "AnyCaught"},
                ],
                "End": True,
            },
            "IntrinsicCaught": {"Type": "Pass", "End": True},
            "RuntimeCaught": {"Type": "Pass", "End": True},
            "AnyCaught": {"Type": "Pass", "End": True},
        },
    }
    machine = _machine(ctx, sfn, role, definition)
    catchers = {"IntrinsicCaught", "RuntimeCaught", "AnyCaught"}

    # Legal neighbour: a well-formed JSON string decodes into the branch output.
    ok = _finish(ctx, sfn, _start(ctx, sfn, machine, {"mode": "decode", "raw": '{"qty": 7}'}))
    assert ok["status"] == "SUCCEEDED", (
        f"a valid StringToJson argument should succeed, got {ok['status']!r} "
        f"error={ok.get('error')!r} cause={ok.get('cause')!r}"
    )
    assert json.loads(ok["output"]) == [{"doc": {"qty": 7}}], (
        f"the Parallel output should hold the decoded document, got {ok['output']!r}"
    )

    # Control: a branch failure is caught by the Parallel's Catch list.
    thrown = _start(ctx, sfn, machine, {"mode": "fail"})
    caught = _finish(ctx, sfn, thrown)
    assert caught["status"] == "SUCCEEDED", (
        f"a branch Fail state should be caught, got {caught['status']!r} "
        f"error={caught.get('error')!r}"
    )
    out = json.loads(caught["output"])
    assert out.get("caught", {}).get("Error") == "Branch.Broken", (
        f"the catcher should record the branch error at $.caught, got {caught['output']!r}"
    )
    assert catchers & set(_entered(sfn, thrown)) == {"AnyCaught"}, (
        f"only the States.ALL catcher should run; entered {_entered(sfn, thrown)!r}"
    )

    # The broken input: the string is not JSON, so the intrinsic cannot evaluate.
    broken = _start(ctx, sfn, machine, {"mode": "decode", "raw": "{qty: 7"})
    failed = _finish(ctx, sfn, broken)
    assert failed["status"] == "FAILED", (
        f"an intrinsic that cannot evaluate should fail the execution, got "
        f"{failed['status']!r} output={failed.get('output')!r}"
    )
    assert failed.get("error") == "States.Runtime", (
        f"expected error 'States.Runtime', got {failed.get('error')!r}"
    )
    cause = failed.get("cause") or ""
    assert "States.StringToJson($.raw)" in cause, (
        f"the cause should name the intrinsic that failed, got {cause!r}"
    )
    entered = set(_entered(sfn, broken))
    assert "Decode" in entered and not (catchers & entered), (
        f"the branch should reach Decode and no catcher may run; entered {sorted(entered)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
