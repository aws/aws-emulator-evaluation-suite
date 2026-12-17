"""math-add-rounds-half-way-arguments."""
from __future__ import annotations

import json
import math
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "math-add-rounds-half-way-arguments"
GROUP = "intrinsic_functions"
SERVICES = ["stepfunctions"]

_ASSUME = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}

_HALVES = (0.5, 1.5, 2.5, -0.5, -1.5, -2.5)

_SUMMER = {
    "Comment": "Adds zero to values that sit exactly between two integers",
    "StartAt": "Round",
    "States": {
        "Round": {
            "Type": "Pass",
            "Parameters": {
                **{f"p{i}.$": f"States.MathAdd($.h[{i}], 0)" for i in range(len(_HALVES))},
                "lit.$": "States.MathAdd(2.5, 0.5)",
            },
            "End": True,
        }
    },
}


def _half_up(x: float) -> int:
    """The nearest integer, a value exactly between two integers going toward positive infinity."""
    return math.floor(x + 0.5)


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
                name=ctx.unique_name("sim2real-halfround-"), definition=json.dumps(_SUMMER),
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


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """States.MathAdd rounds an argument exactly between two integers toward positive infinity
    (2.5 to 3, -2.5 to -2) and returns an integer, whether it is read from input or written inline.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/intrinsic-functions.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")

    role = ctx.unique_name("sim2real-halfround-role-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_ASSUME),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    machines: list = []
    ctx.on_cleanup(lambda: _drop_role(iam, sfn, role, machines))

    machine = _new_machine(ctx, sfn, role_arn)
    machines.append(machine)
    ctx.on_cleanup(lambda arn=machine: _drop_machine(sfn, arn))

    desc = _execute(ctx, sfn, machine, {"h": list(_HALVES)})
    assert desc["status"] == "SUCCEEDED", (
        f"half-way MathAdd ended {desc['status']!r}: error={desc.get('error')!r} "
        f"cause={desc.get('cause')!r}"
    )
    out = json.loads(desc["output"])
    want = {f"p{i}": _half_up(h) for i, h in enumerate(_HALVES)}
    want["lit"] = _half_up(2.5) + _half_up(0.5)
    assert set(out) == set(want), f"expected fields {sorted(want)!r}, got {sorted(out)!r}"
    for key, value in want.items():
        assert type(out[key]) is int and out[key] == value, (
            f"{key}: expected the integer {value!r}, got {out[key]!r} ({type(out[key]).__name__})"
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
