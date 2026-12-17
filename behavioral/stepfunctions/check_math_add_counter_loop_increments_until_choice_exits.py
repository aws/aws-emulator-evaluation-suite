"""math-add-counter-loop-increments-until-choice-exits."""
from __future__ import annotations

import json
import math
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "math-add-counter-loop-increments-until-choice-exits"
GROUP = "intrinsic_functions"
SERVICES = ["stepfunctions"]

_ASSUME = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}

_LOOP = {
    "Comment": "Counts upward by a step until a limit is reached",
    "StartAt": "Bump",
    "States": {
        "Bump": {
            "Type": "Pass",
            "Parameters": {
                "n.$": "States.MathAdd($.n, $.step)",
                "step.$": "$.step",
                "limit.$": "$.limit",
            },
            "Next": "Reached",
        },
        "Reached": {
            "Type": "Choice",
            "Choices": [{"Variable": "$.n", "NumericGreaterThanEqualsPath": "$.limit", "Next": "Stop"}],
            "Default": "Bump",
        },
        "Stop": {"Type": "Succeed"},
    },
}


def _budget(ctx, cap_s: float) -> float:
    """Wait no longer than ``cap_s`` and no longer than the runner leaves this check."""
    left = ctx.time_left()
    return cap_s if left is None else max(15.0, min(cap_s, left - 30.0))


def _gone_or_raise(undo, *missing: str):
    """A cleanup that runs ``undo``; only the named not-found codes mean it is already gone."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return call


def _drop_machine(sfn, arn: str) -> None:
    """Teardown net: delete the machine; it may already be gone."""
    _gone_or_raise(lambda: sfn.delete_state_machine(stateMachineArn=arn), "StateMachineDoesNotExist")()


def _delete_until_gone(ctx, sfn, arn: str) -> None:
    """Delete the machine and read it until DescribeStateMachine no longer finds it."""
    sfn.delete_state_machine(stateMachineArn=arn)
    # A deleted machine stays DELETING for a while before it stops describing.
    stop = time.monotonic() + _budget(ctx, 900.0)
    pause = 2.0
    while _still_described(sfn, arn):
        if time.monotonic() > stop:
            raise AssertionError("the deleted state machine still describes at its deadline")
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)


def _still_described(sfn, arn: str) -> bool:
    """Whether DescribeStateMachine still answers for ``arn``, in any status."""
    try:
        sfn.describe_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
            return False
        raise
    return True


def _describe_refusal(sfn, arn: str) -> tuple:
    """The (code, message) DescribeStateMachine raises for ``arn``; a success raises instead."""
    try:
        desc = sfn.describe_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the machine still describes, status {desc.get('status')!r}")


def _drop_role(iam, sfn, role: str, machines: list) -> None:
    """Delete the role only once every machine made with it no longer describes."""
    if any(_still_described(sfn, m) for m in machines):
        raise AssertionError("role kept: a state machine using it still exists")
    _gone_or_raise(lambda: iam.delete_role(RoleName=role), "NoSuchEntity")()


def _new_machine(ctx, sfn, role_arn: str) -> str:
    """CreateStateMachine, retried with backoff while the fresh role cannot yet be assumed."""
    pause = 1.0
    for attempt in range(10):
        try:
            return sfn.create_state_machine(
                name=ctx.unique_name("sim2real-addloop-"), definition=json.dumps(_LOOP),
                roleArn=role_arn, type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    raise AssertionError("unreachable")


def _execute(ctx, sfn, machine: str, payload: dict) -> dict:
    """Start one execution and read DescribeExecution until it leaves RUNNING."""
    run_arn = sfn.start_execution(stateMachineArn=machine, input=json.dumps(payload))["executionArn"]
    stop = time.monotonic() + _budget(ctx, 120.0)
    while True:
        desc = sfn.describe_execution(executionArn=run_arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > stop:
            raise AssertionError(f"execution with input {payload!r} still RUNNING at its deadline")
        time.sleep(1)


def _bump_outputs(sfn, run_arn: str) -> list:
    """The counter each Bump state exit carried, in event-id order."""
    events = []
    for page in sfn.get_paginator("get_execution_history").paginate(executionArn=run_arn):
        events.extend(page["events"])
    events.sort(key=lambda e: e["id"])
    return [json.loads(e["stateExitedEventDetails"]["output"])["n"] for e in events
            if e["type"] == "PassStateExited" and e["stateExitedEventDetails"]["name"] == "Bump"]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Pass state that feeds States.MathAdd its own previous output counts a loop: each pass adds
    the step once, and the Choice leaves the loop at the first count at or past the limit.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/intrinsic-functions.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")

    role = ctx.unique_name("sim2real-addloop-role-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_ASSUME),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    machines: list = []
    ctx.on_cleanup(lambda: _drop_role(iam, sfn, role, machines))

    machine = _new_machine(ctx, sfn, role_arn)
    machines.append(machine)
    ctx.on_cleanup(lambda arn=machine: _drop_machine(sfn, arn))

    for start, step, limit in ((0, 3, 10), (5, 5, 5), (-20, 7, -1)):
        passes = max(1, math.ceil((limit - start) / step))
        want = [start + step * i for i in range(1, passes + 1)]
        desc = _execute(ctx, sfn, machine, {"n": start, "step": step, "limit": limit})
        assert desc["status"] == "SUCCEEDED", (
            f"loop from {start} by {step} to {limit} ended {desc['status']!r}: "
            f"error={desc.get('error')!r} cause={desc.get('cause')!r}"
        )
        out = json.loads(desc["output"])
        assert out == {"n": want[-1], "step": step, "limit": limit}, (
            f"loop from {start} by {step} to {limit}: expected final n={want[-1]}, got {out!r}"
        )
        counts = _bump_outputs(sfn, desc["executionArn"])
        assert counts == want, (
            f"loop from {start} by {step} to {limit}: Bump exits carried {counts!r}, expected {want!r}"
        )

    _delete_until_gone(ctx, sfn, machine)
    code, message = _describe_refusal(sfn, machine)
    assert code == "StateMachineDoesNotExist", f"describing the deleted machine gave code {code!r}"
    shown = message.replace(machine, "<arn>")
    assert message.startswith("State Machine Does Not Exist: '"), (
        f"refusal message {shown!r} has the wrong opening"
    )
    assert message.endswith(f"{machine}'"), (
        f"refusal message {shown!r} does not end with the machine's quoted ARN"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
