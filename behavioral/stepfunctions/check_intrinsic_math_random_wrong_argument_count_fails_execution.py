"""intrinsic-math-random-wrong-argument-count-fails-execution."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "intrinsic-math-random-wrong-argument-count-fails-execution"
GROUP = "intrinsics"
SERVICES = ["stepfunctions"]

# A one-value range makes every accepted call deterministic: start is the only integer in it.
_BRANCHES = {
    "two": ("DrawTwo", "States.MathRandom(10, 11)"),
    "three": ("DrawThree", "States.MathRandom(10, 11, $.seed)"),
    "one": ("DrawOne", "States.MathRandom(10)"),
    "four": ("DrawFour", "States.MathRandom(10, 11, $.seed, 5)"),
}


def _definition() -> dict:
    """A Choice that routes each execution to one MathRandom call shape, each followed by `After`."""
    states = {
        "Route": {
            "Type": "Choice",
            "Choices": [{"Variable": "$.shape", "StringEquals": shape, "Next": state}
                        for shape, (state, _) in _BRANCHES.items()],
        },
        "After": {"Type": "Pass", "End": True},
    }
    for state, expr in _BRANCHES.values():
        states[state] = {"Type": "Pass", "Parameters": {"n.$": expr}, "Next": "After"}
    return {"StartAt": "Route", "States": states}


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


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """States.MathRandom takes a start, an end and an optional seed: one or four arguments fail the
    execution with States.Runtime 'Invalid arguments in States.MathRandom', two or three succeed.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/intrinsic-functions.html
    """
    sfn = ctx.client("stepfunctions")
    sm_arn = _make_machine(ctx, _make_role(ctx))

    for shape in ("two", "three"):
        expr = _BRANCHES[shape][1]
        good = _execute(ctx, sm_arn, {"shape": shape, "seed": 7})
        assert good["status"] == "SUCCEEDED", (
            f"{expr} must succeed, got {good['status']!r} error={good.get('error')!r} "
            f"cause={good.get('cause')!r}")
        got = json.loads(good["output"])
        assert got == {"n": 10}, f"{expr} over [10, 11) must yield {{'n': 10}}, got {got!r}"

    for shape in ("one", "four"):
        state, expr = _BRANCHES[shape]
        bad = _execute(ctx, sm_arn, {"shape": shape, "seed": 7})
        assert bad["status"] == "FAILED", (
            f"{expr} must fail the execution, got {bad['status']!r} output={bad.get('output')!r}")
        events = _events(sfn, bad["executionArn"])
        entered = [e["id"] for e in events if e["type"] == "PassStateEntered"
                   and e["stateEnteredEventDetails"]["name"] == state]
        assert len(entered) == 1, f"state {state!r} must be entered once, entered ids {entered!r}"
        cause = (f"An error occurred while executing the state '{state}' (entered at the event id "
                 f"#{entered[0]}). There was an error while evaluating the intrinsic function: "
                 f"{expr}. Invalid arguments in States.MathRandom")
        assert (bad.get("error"), bad.get("cause")) == ("States.Runtime", cause), (
            f"{expr}: expected ('States.Runtime', {cause!r}), "
            f"got {(bad.get('error'), bad.get('cause'))!r}")
        assert bad.get("output") is None, f"{expr}: failed execution has output {bad['output']!r}"
        exited = [e["stateExitedEventDetails"]["name"] for e in events
                  if e["type"].endswith("StateExited")]
        assert exited == ["Route"], f"{expr}: only 'Route' may exit, exited {exited!r}"
        names = [e["stateEnteredEventDetails"]["name"] for e in events
                 if e["type"].endswith("StateEntered")]
        assert "After" not in names, f"{expr}: 'After' entered after the failed call: {names!r}"
        ends = [e["type"] for e in events if e["type"].startswith("Execution")
                and e["type"] != "ExecutionStarted"]
        assert ends == ["ExecutionFailed"], f"{expr}: execution end events {ends!r}"

    _retire(ctx, ctx.client("stepfunctions"), sm_arn)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
