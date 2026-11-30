"""intrinsic-array-get-item-returns-element-at-zero-based-index."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "intrinsic-array-get-item-returns-element-at-zero-based-index"
GROUP = "intrinsics"
SERVICES = ["stepfunctions"]

_ASSUME_BY_STATES = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "states.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}

_PICKER = {
    "Comment": "Selects array elements by position",
    "StartAt": "Pick",
    "States": {
        "Pick": {
            "Type": "Pass",
            "Parameters": {
                "head.$": "States.ArrayGetItem($.shelf, 0)",
                "tail.$": "States.ArrayGetItem($.shelf, $.lastPos)",
                "gap.$": "States.ArrayGetItem($.shelf, 3)",
                "inner.$": "States.ArrayGetItem(States.ArrayGetItem($.shelf, 2), 1)",
            },
            "End": True,
        }
    },
}


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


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


def _absent(sfn, arn: str) -> bool:
    try:
        sfn.describe_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
            return True
        raise
    return False


def _delete_and_await(sfn, arn: str, budget_s: float) -> None:
    """Delete the state machine and poll describe until it no longer finds it."""
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + budget_s
    while not _absent(sfn, arn):
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine still described {budget_s:.0f} s after its delete")
        time.sleep(2)


def _delete_role_after(iam, sfn, role_name: str, machines: list) -> None:
    """Delete the role only once every state machine created with it is gone."""
    deadline = time.monotonic() + 40
    for arn in machines:
        while not _absent(sfn, arn):
            if time.monotonic() > deadline:
                raise AssertionError("a state machine was still deleting, so its role was kept")
            time.sleep(2)
    iam.delete_role(RoleName=role_name)


def _make_machine(ctx, sfn, role_arn: str) -> str:
    """Create the picker, retrying only while the fresh role is not yet assumable."""
    name = ctx.unique_name("sim2real-pick-")
    for attempt in range(10):
        try:
            return sfn.create_state_machine(
                name=name,
                definition=json.dumps(_PICKER),
                roleArn=role_arn,
                type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    raise AssertionError("unreachable")


def _finish(ctx, sfn, execution_arn: str) -> dict:
    """Describe the execution until it leaves RUNNING."""
    deadline = time.monotonic() + max(15.0, min(120.0, _time_left(ctx) - 60))
    while True:
        desc = sfn.describe_execution(executionArn=execution_arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING at its deadline: {desc['status']!r}")
        time.sleep(1)


def _pass_exit_output(sfn, execution_arn: str) -> dict:
    """The output recorded in the history when the Pick state exits."""
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=execution_arn)
    exits = [
        e["stateExitedEventDetails"]
        for page in pages
        for e in page["events"]
        if e["type"] == "PassStateExited"
    ]
    assert [x["name"] for x in exits] == ["Pick"], f"Pass exits in history: {exits!r}"
    return json.loads(exits[0]["output"])


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """States.ArrayGetItem returns the element at a zero-based index, whatever its JSON type,
    and nests to reach inside an element; a reordered input array changes which element comes back.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/intrinsic-functions.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")

    role_name = ctx.unique_name("sim2real-pick-role-")
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(_ASSUME_BY_STATES),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    machines: list = []
    ctx.on_cleanup(
        _teardown(lambda: _delete_role_after(iam, sfn, role_name, machines), "NoSuchEntity")
    )

    machine_arn = _make_machine(ctx, sfn, role_arn)
    ctx.on_cleanup(
        _teardown(
            lambda: sfn.delete_state_machine(stateMachineArn=machine_arn),
            "StateMachineDoesNotExist",
        )
    )
    machines.append(machine_arn)

    forward = [{"sku": "kettle", "qty": 2}, "lantern", ["oak", "elm", "ash"], None, 4.25]
    backward = list(reversed(forward))
    for shelf in (forward, backward):
        execution_arn = sfn.start_execution(
            stateMachineArn=machine_arn,
            input=json.dumps({"shelf": shelf, "lastPos": len(shelf) - 1}),
        )["executionArn"]
        desc = _finish(ctx, sfn, execution_arn)
        assert desc["status"] == "SUCCEEDED", (
            f"picker ended {desc['status']!r}: error={desc.get('error')!r} "
            f"cause={desc.get('cause')!r}"
        )
        got = json.loads(desc["output"])
        expected = {
            "head": shelf[0],
            "tail": shelf[len(shelf) - 1],
            "gap": shelf[3],
            "inner": shelf[2][1],
        }
        assert got == expected, f"for shelf {shelf!r} expected {expected!r}, got {got!r}"
        recorded = _pass_exit_output(sfn, execution_arn)
        assert recorded == got, (
            f"history output of Pick {recorded!r} differs from execution output {got!r}"
        )

    _delete_and_await(sfn, machine_arn, max(30.0, _time_left(ctx) - 60))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
