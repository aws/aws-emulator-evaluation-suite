"""intrinsic-array-range-wrong-argument-count-fails-execution."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "intrinsic-array-range-wrong-argument-count-fails-execution"
GROUP = "intrinsic_functions"
SERVICES = ["stepfunctions"]

_GOOD = "States.ArrayRange($.first, $.last, $.step)"
_TOO_FEW = "States.ArrayRange($.first, $.last)"
_TOO_MANY = "States.ArrayRange($.first, $.last, $.step, $.step)"
_DONE = ("SUCCEEDED", "FAILED", "TIMED_OUT", "ABORTED")


def _wait_budget(ctx, cap: float = 120.0) -> float:
    """Seconds one wait may take: bounded by what the runner has left, never below a floor."""
    left = ctx.time_left()
    return max(15.0, min(cap, (left if left is not None else cap) - 20.0))


def _gone(fn, *codes: str):
    """A cleanup that treats only the resource's own not-found codes as already deleted."""

    def undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return undo


def _execution_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-arange-")
    doc = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(doc),
        Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _retire(ctx, sfn, machines: list) -> None:
    """Delete every machine, then wait until none describes, so the role outlives them all."""
    for arn in machines:
        try:
            sfn.delete_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
                raise
    deadline = time.monotonic() + _wait_budget(ctx, 240.0)
    for arn in machines:
        while True:
            try:
                sfn.describe_state_machine(stateMachineArn=arn)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
                    raise
                break
            if time.monotonic() > deadline:
                raise AssertionError("a deleted state machine is still describable")
            time.sleep(2)


def _machine(ctx, sfn, role: str, expr: str, machines: list) -> str:
    """A two-state machine: 'Build' evaluates ``expr``, then 'Keep' passes its result on."""
    definition = {"StartAt": "Build", "States": {
        "Build": {"Type": "Pass", "Parameters": {"value.$": expr}, "Next": "Keep"},
        "Keep": {"Type": "Pass", "End": True}}}
    name = ctx.unique_name("sim2real-arange-sm-")
    for attempt in range(8):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role,
                tags=[{"key": "sim2real", "value": CHECK}])["stateMachineArn"]
        except ClientError as exc:
            # A just-created role can take a few seconds before Step Functions may assume it.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))
            continue
        machines.append(arn)
        return arn
    raise AssertionError("unreachable")


def _execute(ctx, sfn, machine: str, payload: dict) -> dict:
    """Start one execution and return its terminal DescribeExecution."""
    ex = sfn.start_execution(stateMachineArn=machine, input=json.dumps(payload))["executionArn"]

    def _halt(a=ex) -> None:
        if sfn.describe_execution(executionArn=a)["status"] == "RUNNING":
            sfn.stop_execution(executionArn=a)

    ctx.on_cleanup(_gone(_halt, "ExecutionDoesNotExist"))
    deadline = time.monotonic() + _wait_budget(ctx)
    while True:
        desc = sfn.describe_execution(executionArn=ex)
        if desc["status"] in _DONE:
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still {desc['status']!r} when its wait ran out")
        time.sleep(1)


def _events(sfn, ex: str) -> list:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=ex)
    return [e for page in pages for e in page["events"]]


def _assert_refused(sfn, desc: dict, expr: str, label: str) -> None:
    """The execution failed in 'Build' with States.Runtime and the cause naming ``expr``, and went no further."""
    assert desc["status"] == "FAILED", (
        f"{label}: expected FAILED, got {desc['status']!r} output={desc.get('output')!r}")
    assert desc.get("error") == "States.Runtime", (
        f"{label}: expected error 'States.Runtime', got {desc.get('error')!r} "
        f"cause={desc.get('cause')!r}")
    cause = ("An error occurred while executing the state 'Build' (entered at the event id #2). "
             f"There was an error while evaluating the intrinsic function: {expr}. "
             "Invalid arguments in States.ArrayRange")
    assert desc.get("cause") == cause, (
        f"{label}: expected cause {cause!r}, got {desc.get('cause')!r}")
    assert desc.get("output") is None, f"{label}: a failed execution carried output {desc.get('output')!r}"
    events = _events(sfn, desc["executionArn"])
    failed = [e["executionFailedEventDetails"] for e in events if e["type"] == "ExecutionFailed"]
    assert len(failed) == 1 and failed[0].get("error") == "States.Runtime", (
        f"{label}: history should hold one ExecutionFailed with States.Runtime, got {failed!r}")
    entered = [e["stateEnteredEventDetails"]["name"] for e in events
               if "stateEnteredEventDetails" in e]
    exited = [e["stateExitedEventDetails"]["name"] for e in events if "stateExitedEventDetails" in e]
    assert entered == ["Build"] and exited == [], (
        f"{label}: only 'Build' should be entered and none exited, got entered={entered!r} "
        f"exited={exited!r}")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """States.ArrayRange with two or four arguments instead of three is accepted at create but fails
    each execution with States.Runtime before the next state; three arguments build the range.
    """
    sfn = ctx.client("stepfunctions")
    role = _execution_role(ctx)
    machines: list = []
    ctx.on_cleanup(lambda: _retire(ctx, sfn, machines))
    payload = {"first": 3, "last": 11, "step": 4}

    good = _execute(ctx, sfn, _machine(ctx, sfn, role, _GOOD, machines), payload)
    assert good["status"] == "SUCCEEDED", (
        f"three-argument ArrayRange should succeed, got {good['status']!r} "
        f"error={good.get('error')!r} cause={good.get('cause')!r}")
    expected = list(range(payload["first"], payload["last"] + 1, payload["step"]))
    got = json.loads(good["output"]).get("value")
    assert got == expected, f"ArrayRange(3, 11, 4) should be {expected!r}, got {got!r}"

    few = _execute(ctx, sfn, _machine(ctx, sfn, role, _TOO_FEW, machines), payload)
    _assert_refused(sfn, few, _TOO_FEW, "two arguments")

    many = _execute(ctx, sfn, _machine(ctx, sfn, role, _TOO_MANY, machines), payload)
    _assert_refused(sfn, many, _TOO_MANY, "four arguments")
    _retire(ctx, sfn, machines)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
