"""intrinsic-array-range-from-input-paths-stops-at-or-before-the-end."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "intrinsic-array-range-from-input-paths-stops-at-or-before-the-end"
GROUP = "intrinsics"
SERVICES = ["stepfunctions"]

_EXPR = "States.ArrayRange($.first, $.last, $.step)"


def _definition() -> dict:
    return {"StartAt": "Span", "States": {
        "Span": {"Type": "Pass", "Parameters": {"values.$": _EXPR}, "End": True}}}


def _reference(first: int, last: int, step: int) -> list:
    """Inclusive range from first toward last; a step pointing away from last yields nothing."""
    return list(range(first, last + (1 if step > 0 else -1), step))


def _wait_window(ctx, ceiling: float) -> float:
    """A wait bound under the runner's remaining time, never below a short floor."""
    left = ctx.time_left()
    return max(10.0, min(ceiling, (left if left is not None else ceiling) - 15.0))


def _retire(ctx, sfn, arn: str) -> None:
    """Delete the machine and wait until it no longer describes."""
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
            raise
    stop = time.monotonic() + _wait_window(ctx, 240.0)
    while True:
        if not _describes(sfn, arn):
            return
        if time.monotonic() > stop:
            raise AssertionError("state machine still describable after its delete")
        time.sleep(2)


def _describes(sfn, arn: str) -> bool:
    try:
        sfn.describe_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
            return False
        raise
    return True


def _drop_role(iam, sfn, role: str, machines: list) -> None:
    """Delete the role only once no machine made with it still exists, even as DELETING."""
    live = [m for m in machines if _describes(sfn, m)]
    if live:
        raise AssertionError(f"role kept: {len(live)} state machine(s) using it still exist")
    try:
        iam.delete_role(RoleName=role)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _machine(ctx) -> str:
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    role = ctx.unique_name("sim2real-sfn-arrrange-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    machines: list = []
    ctx.on_cleanup(lambda: _drop_role(iam, sfn, role, machines))

    name = ctx.unique_name("sim2real-sfn-arrrange-")
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, roleArn=role_arn, definition=json.dumps(_definition()),
                type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # A new role is not assumable by the service until IAM has propagated it.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    machines.append(arn)
    ctx.on_cleanup(lambda: _retire(ctx, sfn, arn))
    return arn


def _finish(ctx, sfn, machine_arn: str, payload: dict) -> dict:
    """Run one execution to its terminal status and return its description."""
    ex = sfn.start_execution(stateMachineArn=machine_arn, input=json.dumps(payload))["executionArn"]
    stop = time.monotonic() + _wait_window(ctx, 90.0)
    while True:
        desc = sfn.describe_execution(executionArn=ex)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > stop:
            raise AssertionError(f"execution with input {payload!r} still RUNNING at the deadline")
        time.sleep(1)


def _events(sfn, execution_arn: str) -> list:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=execution_arn)
    return [e for page in pages for e in page["events"]]



@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """States.ArrayRange over arguments read from the input includes the end only when a step
    lands on it, yields [start] when start equals end and [] when the step points away from it.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/intrinsic-functions.html
    """
    sfn = ctx.client("stepfunctions")
    machine_arn = _machine(ctx)
    cases = [(0, 10, 4), (5, 5, 1), (-3, 3, 3), (1, 5, -1), (10, 1, -4)]
    for first, last, step in cases:
        payload = {"first": first, "last": last, "step": step}
        desc = _finish(ctx, sfn, machine_arn, payload)
        assert desc["status"] == "SUCCEEDED", (
            f"ArrayRange{(first, last, step)!r} must succeed, got {desc['status']!r} "
            f"error={desc.get('error')!r} cause={desc.get('cause')!r}"
        )
        want = {"values": _reference(first, last, step)}
        got = json.loads(desc["output"])
        assert got == want, f"ArrayRange{(first, last, step)!r}: expected {want!r}, got {got!r}"
        exits = [e["stateExitedEventDetails"] for e in _events(sfn, desc["executionArn"])
                 if e["type"] == "PassStateExited"]
        assert len(exits) == 1 and json.loads(exits[0]["output"]) == want, (
            f"ArrayRange{(first, last, step)!r}: the Span exit event shows {exits!r}"
        )
    # Deletion outlasts the teardown budget, so it is awaited here, before the role goes.
    _retire(ctx, sfn, machine_arn)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
