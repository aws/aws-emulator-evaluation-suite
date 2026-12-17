"""array-range-output-drives-map-iterations-in-order."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "array-range-output-drives-map-iterations-in-order"
GROUP = "intrinsic_functions"
SERVICES = ["stepfunctions"]

_ASSUME = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}

_FANOUT = {
    "Comment": "Builds an index list, then visits each index in an inline Map",
    "StartAt": "Indexes",
    "States": {
        "Indexes": {
            "Type": "Pass",
            "Parameters": {"ids.$": "States.ArrayRange($.from, $.to, $.by)"},
            "Next": "Visit",
        },
        "Visit": {
            "Type": "Map",
            "ItemsPath": "$.ids",
            "ItemSelector": {"value.$": "$$.Map.Item.Value", "pos.$": "$$.Map.Item.Index"},
            "ItemProcessor": {
                "ProcessorConfig": {"Mode": "INLINE"},
                "StartAt": "Double",
                "States": {
                    "Double": {
                        "Type": "Pass",
                        "Parameters": {
                            "pos.$": "$.pos",
                            "twice.$": "States.MathAdd($.value, $.value)",
                        },
                        "End": True,
                    }
                },
            },
            "End": True,
        },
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
                name=ctx.unique_name("sim2real-rangemap-"), definition=json.dumps(_FANOUT),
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


def _iterations_succeeded(sfn, run_arn: str) -> int:
    """How many Map iterations the execution history records as succeeded."""
    count = 0
    for page in sfn.get_paginator("get_execution_history").paginate(executionArn=run_arn):
        count += sum(1 for e in page["events"] if e["type"] == "MapIterationSucceeded")
    return count


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """The array States.ArrayRange builds is a list a Map state iterates: one iteration per element,
    each seeing its value and zero-based index, with the Map output in range order.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/intrinsic-functions.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")

    role = ctx.unique_name("sim2real-rangemap-role-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_ASSUME),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    machines: list = []
    ctx.on_cleanup(lambda: _drop_role(iam, sfn, role, machines))

    machine = _new_machine(ctx, sfn, role_arn)
    machines.append(machine)
    ctx.on_cleanup(lambda arn=machine: _drop_machine(sfn, arn))

    for first, last, by in ((2, 14, 3), (10, 1, -4)):
        values = list(range(first, last + (1 if by > 0 else -1), by))
        desc = _execute(ctx, sfn, machine, {"from": first, "to": last, "by": by})
        assert desc["status"] == "SUCCEEDED", (
            f"range {first}..{last} by {by} ended {desc['status']!r}: "
            f"error={desc.get('error')!r} cause={desc.get('cause')!r}"
        )
        want = [{"pos": i, "twice": 2 * v} for i, v in enumerate(values)]
        got = json.loads(desc["output"])
        assert got == want, f"range {first}..{last} by {by}: Map output {got!r}, expected {want!r}"
        done = _iterations_succeeded(sfn, desc["executionArn"])
        assert done == len(values), (
            f"range {first}..{last} by {by}: {done} MapIterationSucceeded events, expected {len(values)}"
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
