"""intrinsic-math-random-string-bound-fails-execution."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "intrinsic-math-random-string-bound-fails-execution"
GROUP = "intrinsic_functions"
SERVICES = ["stepfunctions"]

_DONE = ("SUCCEEDED", "FAILED", "TIMED_OUT", "ABORTED")
_MARK = [{"key": "sim2real", "value": "intrinsic-random-type"}]


def _wait_budget(ctx, floor_s: float = 20.0) -> float:
    """Seconds a single poll may spend: what the runner leaves, less a teardown margin."""
    left = ctx.time_left()
    return floor_s if left is None else max(floor_s, left - 60.0)


def _guarded(undo, *gone: str):
    """Run ``undo``; only the named not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _execution_role(ctx) -> str:
    """A role Step Functions may assume; Pass states call nothing, so it carries no policy."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-randtype-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                       "Principal": {"Service": "states.amazonaws.com"}}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": "intrinsic-random-type"}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_guarded(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _drop_machine(sfn, arn: str, budget_s: float) -> None:
    """Delete the machine and wait until it is gone, so its role outlives it."""
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine still present {budget_s:.0f}s after its delete")
        time.sleep(2)


def _shaped(ctx, arn: str, tail: str) -> None:
    """Assert a Step Functions ARN sits in this run's Region and account and ends in ``tail``."""
    pattern = rf"arn:aws[a-z-]*:states:{re.escape(ctx.region)}:{ctx.account}:{re.escape(tail)}"
    assert re.fullmatch(pattern, arn), f"ARN {arn!r} does not match {pattern!r}"


def _machine(ctx, sfn, definition: dict, role_arn: str) -> str:
    """Create a STANDARD machine, retrying only while the new role's trust propagates."""
    name = ctx.unique_name("sim2real-randtype-sm-")
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn,
                type="STANDARD", tags=_MARK,
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
            continue
        ctx.on_cleanup(lambda a=arn: _drop_machine(sfn, a, 40.0))
        _shaped(ctx, arn, f"stateMachine:{name}")
        return arn
    raise AssertionError("unreachable")


def _execute(ctx, sfn, machine_arn: str, document: dict) -> dict:
    """Start one execution and return DescribeExecution once it reaches a terminal status."""
    run_name = ctx.unique_name("sim2real-run-")
    run_arn = sfn.start_execution(
        stateMachineArn=machine_arn, name=run_name, input=json.dumps(document),
    )["executionArn"]

    def stop_if_live(a=run_arn) -> None:
        if sfn.describe_execution(executionArn=a)["status"] == "RUNNING":
            sfn.stop_execution(executionArn=a)

    ctx.on_cleanup(_guarded(stop_if_live, "ExecutionDoesNotExist"))
    _shaped(ctx, run_arn, f"execution:{machine_arn.rsplit(':', 1)[1]}:{run_name}")
    budget = _wait_budget(ctx)
    deadline = time.monotonic() + budget
    while True:
        seen = sfn.describe_execution(executionArn=run_arn)
        if seen["status"] in _DONE:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still {seen['status']!r} after {budget:.0f}s")
        time.sleep(1)


def _event_log(sfn, run_arn: str) -> list:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=run_arn)
    return [event for page in pages for event in page["events"]]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """States.MathRandom draws from [start, end): twelve draws between bounds 7 and 8 all yield 7,
    while the string "7" as the start fails the execution with States.Runtime before the state exits.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/intrinsic-functions.html
    """
    sfn = ctx.client("stepfunctions")
    call = "States.MathRandom($.low, $.high)"
    draws = [f"d{i:02d}" for i in range(12)]
    definition = {
        "Comment": "draw twelve integers between the bounds",
        "StartAt": "Draw",
        "States": {
            "Draw": {"Type": "Pass", "Parameters": {f"{k}.$": call for k in draws},
                     "Next": "After"},
            "After": {"Type": "Pass", "End": True},
        },
    }
    machine_arn = _machine(ctx, sfn, definition, _execution_role(ctx))

    numeric = _execute(ctx, sfn, machine_arn, {"low": 7, "high": 8})
    assert numeric["status"] == "SUCCEEDED", (
        f"MathRandom(7, 8) should succeed, got {numeric['status']!r} "
        f"error={numeric.get('error')!r} cause={numeric.get('cause')!r}"
    )
    got = json.loads(numeric["output"])
    assert got == {k: 7 for k in draws}, f"[7, 8) holds only 7, so every draw is 7, got {got!r}"

    textual = _execute(ctx, sfn, machine_arn, {"low": "7", "high": 8})
    assert textual["status"] == "FAILED", (
        f"a string start bound should fail the execution, got {textual['status']!r} "
        f"output={textual.get('output')!r}"
    )
    cause = (
        "An error occurred while executing the state 'Draw' (entered at the event id #2). "
        f"There was an error while evaluating the intrinsic function: {call}. "
        "Invalid arguments in States.MathRandom"
    )
    assert (textual.get("error"), textual.get("cause")) == ("States.Runtime", cause), (
        f"expected States.Runtime with cause {cause!r}, got "
        f"{textual.get('error')!r} / {textual.get('cause')!r}"
    )
    assert textual.get("output") is None, f"the failed run still produced {textual.get('output')!r}"

    events = _event_log(sfn, textual["executionArn"])
    entered = [e["stateEnteredEventDetails"]["name"] for e in events
               if e["type"] == "PassStateEntered"]
    exited = [e["stateExitedEventDetails"]["name"] for e in events if e["type"] == "PassStateExited"]
    assert (entered, exited) == (["Draw"], []), (
        f"only 'Draw' should be entered and none exited, history gave entered={entered!r} "
        f"exited={exited!r}"
    )
    failure = [e["executionFailedEventDetails"] for e in events if e["type"] == "ExecutionFailed"]
    assert failure == [{"error": "States.Runtime", "cause": cause}], (
        f"history should end in one ExecutionFailed with that cause, got {failure!r}"
    )
    # Deleting here, inside the check's own budget, keeps the role alive until the machine is gone.
    _drop_machine(sfn, machine_arn, _wait_budget(ctx))

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
