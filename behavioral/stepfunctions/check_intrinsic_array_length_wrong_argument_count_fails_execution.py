"""intrinsic-array-length-wrong-argument-count-fails-execution."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "intrinsic-array-length-wrong-argument-count-fails-execution"
GROUP = "intrinsics"
SERVICES = ["stepfunctions"]

# Each branch evaluates States.ArrayLength with a different argument count.
_EXPRESSIONS = {
    "Single": "States.ArrayLength($.items)",
    "Empty": "States.ArrayLength()",
    "Double": "States.ArrayLength($.items, $.items)",
}


def _definition() -> dict:
    states = {
        "Route": {
            "Type": "Choice",
            "Choices": [{"Variable": "$.arity", "StringEquals": name, "Next": name}
                        for name in _EXPRESSIONS],
            "Default": "Single",
        }
    }
    for name, expr in _EXPRESSIONS.items():
        states[name] = {"Type": "Pass", "Parameters": {"count.$": expr}, "End": True}
    return {"StartAt": "Route", "States": states}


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
    role = ctx.unique_name("sim2real-sfn-arity-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    machines: list = []
    ctx.on_cleanup(lambda: _drop_role(iam, sfn, role, machines))

    name = ctx.unique_name("sim2real-sfn-arity-")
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


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """States.ArrayLength takes exactly one argument: called with none or with two it fails the
    execution with States.Runtime naming the call, while one array argument yields its length.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/intrinsic-functions.html
    """
    sfn = ctx.client("stepfunctions")
    machine_arn = _machine(ctx)
    items = ["north", "east", "south", "west", "up"]

    control = _finish(ctx, sfn, machine_arn, {"arity": "Single", "items": items})
    assert control["status"] == "SUCCEEDED", (
        f"one-argument ArrayLength must succeed, got {control['status']!r} "
        f"error={control.get('error')!r} cause={control.get('cause')!r}"
    )
    assert json.loads(control["output"]) == {"count": len(items)}, (
        f"ArrayLength of a {len(items)}-item array gave {control.get('output')!r}"
    )

    for state in ("Empty", "Double"):
        desc = _finish(ctx, sfn, machine_arn, {"arity": state, "items": items})
        assert desc["status"] == "FAILED", (
            f"{_EXPRESSIONS[state]} must fail the execution, got {desc['status']!r} "
            f"output={desc.get('output')!r}"
        )
        events = _events(sfn, desc["executionArn"])
        entered = [e["id"] for e in events if e["type"] == "PassStateEntered"
                   and e["stateEnteredEventDetails"]["name"] == state]
        assert len(entered) == 1, f"expected state {state!r} entered once, got event ids {entered!r}"
        expected = ("States.Runtime", (
            f"An error occurred while executing the state '{state}' (entered at the event id "
            f"#{entered[0]}). There was an error while evaluating the intrinsic function: "
            f"{_EXPRESSIONS[state]}. Invalid arguments in States.ArrayLength"
        ))
        assert (desc.get("error"), desc.get("cause")) == expected, (
            f"expected {expected!r}, got {(desc.get('error'), desc.get('cause'))!r}"
        )
        assert desc.get("output") is None, f"{state} produced output {desc.get('output')!r}"
        exited = [e for e in events if e["type"] == "PassStateExited"]
        assert exited == [], f"the failing Pass state must not exit; history shows {exited!r}"
        assert events[-1]["type"] == "ExecutionFailed", (
            f"history must end in ExecutionFailed, ends in {events[-1]['type']!r}"
        )

    again = _finish(ctx, sfn, machine_arn, {"arity": "Single", "items": items[:2]})
    assert again["status"] == "SUCCEEDED" and json.loads(again["output"]) == {"count": 2}, (
        f"the same machine must still count a 2-item array after the failures, got "
        f"{again['status']!r} {again.get('output')!r}"
    )
    # Deletion outlasts the teardown budget, so it is awaited here, before the role goes.
    _retire(ctx, sfn, machine_arn)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
