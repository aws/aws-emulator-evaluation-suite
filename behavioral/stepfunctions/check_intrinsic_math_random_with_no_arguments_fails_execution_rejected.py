"""intrinsic-math-random-with-no-arguments-fails-execution-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "intrinsic-math-random-with-no-arguments-fails-execution-rejected"
GROUP = "intrinsics"
SERVICES = ["stepfunctions"]

_BARE = "States.MathRandom()"
_BOUNDED = "States.MathRandom($.from, $.to)"
_ASSUME = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                   "Principal": {"Service": "states.amazonaws.com"}}],
})
_OVER = frozenset({"SUCCEEDED", "FAILED", "TIMED_OUT", "ABORTED"})


def _tolerant(fn, *gone):
    """Wrap a delete so that only the resource's own not-found codes pass silently."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _seconds(ctx, ceiling: float) -> float:
    left = ctx.time_left()
    return ceiling if left is None else max(10.0, min(ceiling, left - 25.0))


def _service_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-sfn-mr0-")
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=_ASSUME,
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_tolerant(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _drop(ctx, sfn, arn: str) -> None:
    """Delete a machine; return once it reads DELETING or not found, so the role outlasts it."""
    _tolerant(lambda: sfn.delete_state_machine(stateMachineArn=arn), "StateMachineDoesNotExist")()
    deadline = time.monotonic() + _seconds(ctx, 50.0)
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn).get("status")
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if status == "DELETING":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"deleted state machine still reads {status!r}")
        time.sleep(2)


def _two_step_machine(ctx, sfn, role_arn: str, expression: str) -> str:
    """'Pick' evaluates ``expression`` into $.n, then 'Settle' ends the execution."""
    definition = {"StartAt": "Pick", "States": {
        "Pick": {"Type": "Pass", "Parameters": {"n.$": expression}, "Next": "Settle"},
        "Settle": {"Type": "Pass", "End": True}}}
    name = ctx.unique_name("sim2real-sfn-mr0-")
    for attempt in range(8):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}])["stateMachineArn"]
        except ClientError as exc:
            # A just-created role can be refused until IAM has propagated it.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 8))
            continue
        ctx.on_cleanup(lambda a=arn: _drop(ctx, sfn, a))
        return arn
    raise AssertionError("state machine was never created")


def _stop_if_live(sfn, arn: str) -> None:
    try:
        if sfn.describe_execution(executionArn=arn)["status"] == "RUNNING":
            sfn.stop_execution(executionArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ExecutionDoesNotExist":
            raise


def _finish(ctx, sfn, machine: str, document: dict) -> dict:
    arn = sfn.start_execution(stateMachineArn=machine, name=ctx.unique_name("mr0-"),
                              input=json.dumps(document))["executionArn"]
    ctx.on_cleanup(lambda a=arn: _stop_if_live(sfn, a))
    deadline = time.monotonic() + _seconds(ctx, 90.0)
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] in _OVER:
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still {desc['status']!r} at the end of its wait")
        time.sleep(1)


def _history(sfn, arn: str) -> list:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=arn)
    return [event for page in pages for event in page["events"]]


def _entered(events: list) -> list:
    return [e["stateEnteredEventDetails"]["name"] for e in events if "stateEnteredEventDetails" in e]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """States.MathRandom() with no start or end is accepted at create, then fails each execution
    in its state with States.Runtime before the next state; the bounded call draws from [10, 11).

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/intrinsic-functions.html
    """
    sfn = ctx.client("stepfunctions")
    role_arn = _service_role(ctx)

    control = _two_step_machine(ctx, sfn, role_arn, _BOUNDED)
    good = _finish(ctx, sfn, control, {"from": 10, "to": 11})
    assert good["status"] == "SUCCEEDED", (
        f"{_BOUNDED} must succeed, got {good['status']!r} error={good.get('error')!r} "
        f"cause={good.get('cause')!r}")
    assert json.loads(good["output"]) == {"n": 10}, (
        f"{_BOUNDED} over [10, 11) must yield 10, got {good['output']!r}")
    assert _entered(_history(sfn, good["executionArn"])) == ["Pick", "Settle"], (
        "the control execution must pass through 'Pick' then 'Settle'")

    broken = _two_step_machine(ctx, sfn, role_arn, _BARE)
    bad = _finish(ctx, sfn, broken, {"from": 10, "to": 11})
    assert bad["status"] == "FAILED", (
        f"{_BARE} must fail the execution, got {bad['status']!r} output={bad.get('output')!r}")
    assert bad.get("error") == "States.Runtime", (
        f"expected error 'States.Runtime', got {bad.get('error')!r}")
    cause = ("An error occurred while executing the state 'Pick' (entered at the event id #2). "
             f"There was an error while evaluating the intrinsic function: {_BARE}. "
             "Invalid arguments in States.MathRandom")
    assert bad.get("cause") == cause, f"expected cause {cause!r}, got {bad.get('cause')!r}"
    assert bad.get("output") is None, f"a failed execution carried output {bad.get('output')!r}"

    events = _history(sfn, bad["executionArn"])
    assert _entered(events) == ["Pick"], (
        f"only 'Pick' may be entered before the failure, got {_entered(events)!r}")
    exited = [e for e in events if "stateExitedEventDetails" in e]
    assert exited == [], f"no state may exit after the failed evaluation, got {exited!r}"
    failed = [e["executionFailedEventDetails"] for e in events if e["type"] == "ExecutionFailed"]
    assert failed == [{"error": "States.Runtime", "cause": cause}], (
        f"history must record one ExecutionFailed with the same error and cause, got {failed!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
