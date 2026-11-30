"""intrinsic-states-array-accepts-zero-and-many-arguments."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "intrinsic-states-array-accepts-zero-and-many-arguments"
GROUP = "intrinsics"
SERVICES = ["stepfunctions"]

_WIDE_PATHS = [f"$.v{i}" for i in range(12)]


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _ignore_missing(action, *missing: str):
    """Run a delete in cleanup; a code outside ``missing`` propagates."""

    def runner() -> None:
        try:
            action()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return runner


def _absent(sfn, arn: str) -> str | None:
    """None once the machine reads as not found, else its current status."""
    try:
        return sfn.describe_state_machine(stateMachineArn=arn)["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
            return None
        raise


def _release(sfn, arn: str, span_s: float) -> None:
    """Halt anything still running, delete the machine, and poll until it reads as not found."""
    for page in sfn.get_paginator("list_executions").paginate(stateMachineArn=arn,
                                                               statusFilter="RUNNING"):
        for e in page["executions"]:
            sfn.stop_execution(executionArn=e["executionArn"])
    sfn.delete_state_machine(stateMachineArn=arn)
    end = time.monotonic() + span_s
    step = 2.0
    while True:
        status = _absent(sfn, arn)
        if status is None:
            return
        if time.monotonic() > end:
            raise AssertionError(f"state machine still {status!r} {span_s:.0f}s after deletion")
        time.sleep(step)
        step = min(step * 1.5, 10.0)


def _unused_role_delete(iam, sfn, role: str, holders: list) -> None:
    """Delete the role, but never while a machine made with it still exists."""
    for arn in holders:
        status = _absent(sfn, arn)
        if status is not None:
            raise AssertionError(f"role left in place: a machine made with it is {status!r}")
    iam.delete_role(RoleName=role)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """States.Array takes zero or more arguments: with none it yields an empty array that nests and
    counts as length 0, and twelve arguments come back in order with their JSON types intact.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/intrinsic-functions.html
    """
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")

    role = ctx.unique_name("sim2real-sarr-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    holders: list = []
    ctx.on_cleanup(_ignore_missing(lambda: _unused_role_delete(iam, sfn, role, holders),
                                   "NoSuchEntity"))

    definition = {
        "StartAt": "Build",
        "States": {
            "Build": {
                "Type": "Pass",
                "Parameters": {
                    "empty.$": "States.Array()",
                    "emptyLength.$": "States.ArrayLength(States.Array())",
                    "nested.$": "States.Array(States.Array())",
                    "wide.$": f"States.Array({', '.join(_WIDE_PATHS)})",
                },
                "End": True,
            }
        },
    }
    machine = None
    for attempt in range(8):
        try:
            machine = sfn.create_state_machine(
                name=ctx.unique_name("sim2real-sarr-"), definition=json.dumps(definition),
                roleArn=role_arn, tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # A just-created role can take a few seconds before Step Functions may assume it.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    holders.append(machine)
    ctx.on_cleanup(_ignore_missing(lambda m=machine: _release(sfn, m, 25.0),
                                   "StateMachineDoesNotExist"))

    seed = ctx.unique_name("s-")
    values = [seed, 0, -1.5, True, False, None, {"k": seed}, [], [1, [2]], "", "{}", 2147483648]
    payload = {f"v{i}": v for i, v in enumerate(values)}

    execution = sfn.start_execution(stateMachineArn=machine, input=json.dumps(payload))["executionArn"]
    deadline = time.monotonic() + max(20.0, min(120.0, _time_left(ctx) - 60.0))
    while True:
        desc = sfn.describe_execution(executionArn=execution)
        if desc["status"] != "RUNNING":
            break
        if time.monotonic() > deadline:
            raise AssertionError("the States.Array execution never reached a terminal status")
        time.sleep(1)

    assert desc["status"] == "SUCCEEDED", (
        f"States.Array with zero or twelve arguments must succeed, got {desc['status']!r} "
        f"error={desc.get('error')!r} cause={desc.get('cause')!r}"
    )
    out = json.loads(desc["output"])
    assert out["empty"] == [], f"States.Array() must be an empty array, got {out['empty']!r}"
    assert out["emptyLength"] == 0, (
        f"States.ArrayLength(States.Array()) must be 0, got {out['emptyLength']!r}"
    )
    assert out["nested"] == [[]], (
        f"States.Array(States.Array()) must be one empty array inside an array, got {out['nested']!r}"
    )
    assert out["wide"] == values, (
        f"twelve arguments must come back in order with their types: want {values!r}, got {out['wide']!r}"
    )

    events = [ev for page in sfn.get_paginator("get_execution_history").paginate(executionArn=execution)
              for ev in page["events"]]
    exits = [ev["stateExitedEventDetails"] for ev in events if ev["type"] == "PassStateExited"]
    assert len(exits) == 1 and exits[0]["name"] == "Build", f"expected one exit of 'Build', got {exits!r}"
    state_out = json.loads(exits[0]["output"])
    assert state_out == out, f"the Build state's exit output {state_out!r} differs from the execution output"

    # The machine must be gone before cleanup may delete the role it was created with.
    _release(sfn, machine, max(30.0, min(240.0, _time_left(ctx) - 45.0)))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
