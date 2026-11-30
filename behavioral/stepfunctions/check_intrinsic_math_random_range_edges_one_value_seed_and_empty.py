"""intrinsic-math-random-range-edges-one-value-seed-and-empty."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "intrinsic-math-random-range-edges-one-value-seed-and-empty"
GROUP = "intrinsics"
SERVICES = ["stepfunctions"]

_SEEDED = "States.MathRandom(1, 1000000, $.seed)"
_EMPTY = "States.MathRandom(5, 5)"


def _definition() -> dict:
    """`draw` evaluates the one-value and seeded ranges; `empty` evaluates a range with no integer."""
    return {
        "StartAt": "Route",
        "States": {
            "Route": {
                "Type": "Choice",
                "Choices": [{"Variable": "$.mode", "StringEquals": "empty", "Next": "Empty"}],
                "Default": "Draw",
            },
            "Draw": {
                "Type": "Pass",
                "Parameters": {
                    "one.$": "States.MathRandom(7, 8)",
                    "zero.$": "States.MathRandom(0, 1)",
                    "negative.$": "States.MathRandom(-3, -2)",
                    "seeded.$": _SEEDED,
                },
                "End": True,
            },
            "Empty": {"Type": "Pass", "Parameters": {"n.$": _EMPTY}, "Next": "After"},
            "After": {"Type": "Pass", "End": True},
        },
    }


def _wait_budget(ctx) -> float:
    left = ctx.time_left()
    return 120.0 if left is None else max(10.0, min(120.0, left - 30.0))


def _gone(fn, code: str) -> None:
    """Run a delete; only `code` means it was already absent."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != code:
            raise


def _make_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-sfn-rand-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(lambda: _gone(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _drop_machine(sfn, arn: str) -> None:
    """Delete the machine and wait until it no longer resolves, so its role outlives it."""
    _gone(lambda: sfn.delete_state_machine(stateMachineArn=arn), "StateMachineDoesNotExist")
    for _ in range(20):
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        time.sleep(2)
    raise AssertionError("state machine still resolves 40 s after its delete")


def _retire(ctx, sfn, arn: str) -> None:
    """Delete the machine and poll until DescribeStateMachine reports it does not exist."""
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + _wait_budget(ctx)
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"deleted state machine still resolves, status {status!r}")
        time.sleep(2)


def _make_machine(ctx, role_arn: str) -> str:
    """Create the machine, retrying only while the new role is not yet assumable."""
    sfn = ctx.client("stepfunctions")
    name = ctx.unique_name("sim2real-sfn-rand-")
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(_definition()), roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}])["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
            continue
        ctx.on_cleanup(lambda a=arn: _drop_machine(sfn, a))
        return arn
    raise AssertionError("unreachable")


def _stop_running(sfn, arn: str) -> None:
    """Stop the execution if it is still running; a deleted machine's executions may be gone."""
    try:
        status = sfn.describe_execution(executionArn=arn)["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ExecutionDoesNotExist":
            return
        raise
    if status == "RUNNING":
        sfn.stop_execution(executionArn=arn)


def _execute(ctx, sm_arn: str, payload: dict) -> dict:
    """Start one execution and return DescribeExecution once it leaves RUNNING."""
    sfn = ctx.client("stepfunctions")
    ex = sfn.start_execution(stateMachineArn=sm_arn, name=ctx.unique_name("rand-"),
                             input=json.dumps(payload))["executionArn"]
    ctx.on_cleanup(lambda a=ex: _stop_running(sfn, a))
    deadline = time.monotonic() + _wait_budget(ctx)
    while True:
        desc = sfn.describe_execution(executionArn=ex)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING at its deadline: {desc['status']!r}")
        time.sleep(1)


def _events(sfn, ex_arn: str) -> list:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=ex_arn)
    return [e for page in pages for e in page["events"]]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """States.MathRandom over a one-integer range returns its start (zero and negatives too), a
    repeated seed repeats the draw across executions, and an empty range fails with States.Runtime.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/intrinsic-functions.html
    """
    sfn = ctx.client("stepfunctions")
    sm_arn = _make_machine(ctx, _make_role(ctx))

    draws = []
    for _ in range(2):
        desc = _execute(ctx, sm_arn, {"mode": "draw", "seed": 314159})
        assert desc["status"] == "SUCCEEDED", (
            f"the draw execution must succeed, got {desc['status']!r} "
            f"error={desc.get('error')!r} cause={desc.get('cause')!r}")
        draws.append(json.loads(desc["output"]))
    for out in draws:
        fixed = {k: out.get(k) for k in ("one", "zero", "negative")}
        assert fixed == {"one": 7, "zero": 0, "negative": -3}, (
            f"one-integer ranges must return their start, got {fixed!r}")
        seeded = out.get("seeded")
        assert isinstance(seeded, int) and not isinstance(seeded, bool) and 1 <= seeded < 1000000, (
            f"{_SEEDED} must be an integer in [1, 1000000), got {seeded!r}")
    assert draws[0]["seeded"] == draws[1]["seeded"], (
        f"the same seed must repeat the draw: {draws[0]['seeded']!r} then {draws[1]['seeded']!r}")

    bad = _execute(ctx, sm_arn, {"mode": "empty"})
    assert bad["status"] == "FAILED", (
        f"{_EMPTY} must fail the execution, got {bad['status']!r} output={bad.get('output')!r}")
    events = _events(sfn, bad["executionArn"])
    entered = [e["id"] for e in events if e["type"] == "PassStateEntered"
               and e["stateEnteredEventDetails"]["name"] == "Empty"]
    assert len(entered) == 1, f"state 'Empty' must be entered once, entered ids {entered!r}"
    cause = (f"An error occurred while executing the state 'Empty' (entered at the event id "
             f"#{entered[0]}). There was an error while evaluating the intrinsic function: "
             f"{_EMPTY}. Invalid arguments in States.MathRandom")
    assert (bad.get("error"), bad.get("cause")) == ("States.Runtime", cause), (
        f"expected ('States.Runtime', {cause!r}), got {(bad.get('error'), bad.get('cause'))!r}")
    assert bad.get("output") is None, f"failed execution has output {bad['output']!r}"
    names = [e["stateEnteredEventDetails"]["name"] for e in events
             if e["type"].endswith("StateEntered")]
    assert names == ["Route", "Empty"], f"states entered around the empty range: {names!r}"

    _retire(ctx, ctx.client("stepfunctions"), sm_arn)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
