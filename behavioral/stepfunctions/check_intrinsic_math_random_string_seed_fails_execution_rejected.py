"""intrinsic-math-random-string-seed-fails-execution-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "intrinsic-math-random-string-seed-fails-execution-rejected"
GROUP = "intrinsics"
SERVICES = ["stepfunctions"]

_DRAW_STATE = "SeededDraw"
_EXPR = "States.MathRandom($.low, $.high, $.seed)"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on anything but the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _bound(ctx, want_s: float) -> float:
    """Seconds a wait may take: ``want_s``, cut to what the check has left, at least 10."""
    left = ctx.time_left()
    return want_s if left is None else max(10.0, min(want_s, left - 20.0))


def _assumable_role(ctx, iam) -> str:
    """An execution role with only a trust policy: the workflow calls no other service."""
    name = ctx.unique_name("sim2real-sfn-seed-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                       "Principal": {"Service": "states.amazonaws.com"}}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return arn


def _delete_and_wait(ctx, sfn, arn: str) -> None:
    """Delete the workflow and poll its description until the service no longer has it."""
    _teardown(lambda: sfn.delete_state_machine(stateMachineArn=arn), "StateMachineDoesNotExist")()
    limit = _bound(ctx, 180.0)
    deadline = time.monotonic() + limit
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"the workflow was still described {limit:.0f}s after deletion")
        time.sleep(2)


def _seeded_workflow(ctx, sfn, role_arn: str) -> str:
    definition = {
        "StartAt": _DRAW_STATE,
        "States": {
            _DRAW_STATE: {"Type": "Pass", "Parameters": {"draw.$": _EXPR}, "Next": "Drawn"},
            "Drawn": {"Type": "Pass", "End": True},
        },
    }
    name = ctx.unique_name("sim2real-sfn-seed-")
    for attempt in range(8):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn,
                type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # IAM may not have propagated the new role to the service yet.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(lambda a=arn: _delete_and_wait(ctx, sfn, a))
    return arn


def _settle(ctx, sfn, machine: str, document: dict) -> dict:
    """Start an execution on ``document`` and return its description after it stops running."""
    started = sfn.start_execution(stateMachineArn=machine, input=json.dumps(document))
    limit = _bound(ctx, 90.0)
    deadline = time.monotonic() + limit
    while True:
        desc = sfn.describe_execution(executionArn=started["executionArn"])
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"the run on {document!r} was RUNNING after {limit:.0f}s")
        time.sleep(1)


def _pass_visits(sfn, execution_arn: str) -> tuple[list, list]:
    """Names of the Pass states entered and exited during one execution."""
    entered, exited = [], []
    for page in sfn.get_paginator("get_execution_history").paginate(executionArn=execution_arn):
        for event in page["events"]:
            if event["type"] == "PassStateEntered":
                entered.append(event["stateEnteredEventDetails"]["name"])
            elif event["type"] == "PassStateExited":
                exited.append(event["stateExitedEventDetails"]["name"])
    return entered, exited


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """States.MathRandom's optional seed is a number: seed 42 draws from [3, 4) and yields 3,
    while the string "42" as the seed fails the execution with States.Runtime inside the state.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/intrinsic-functions.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    machine = _seeded_workflow(ctx, sfn, _assumable_role(ctx, iam))

    numeric = {"low": 3, "high": 4, "seed": 42}
    good = _settle(ctx, sfn, machine, numeric)
    assert good["status"] == "SUCCEEDED", (
        f"seed 42 ended {good['status']!r}: {good.get('error')!r} {good.get('cause')!r}"
    )
    assert json.loads(good["output"]) == {"draw": 3}, (
        f"MathRandom(3, 4, 42) gave {good['output']!r}; [3, 4) holds only 3"
    )

    bad = _settle(ctx, sfn, machine, {"low": 3, "high": 4, "seed": "42"})
    got = (bad["status"], bad.get("error"))
    assert got == ("FAILED", "States.Runtime"), (
        f"the string seed ended {got!r}, cause {bad.get('cause')!r}, output {bad.get('output')!r}; "
        "expected FAILED with States.Runtime"
    )
    cause = bad.get("cause") or ""
    assert f"'{_DRAW_STATE}'" in cause and "States.MathRandom" in cause, (
        f"the failure cause names neither the state nor the function: {cause!r}"
    )
    entered, exited = _pass_visits(sfn, bad["executionArn"])
    assert (entered, exited) == ([_DRAW_STATE], []), (
        f"the failure must stop inside {_DRAW_STATE}; entered {entered!r}, exited {exited!r}"
    )

    again = _settle(ctx, sfn, machine, numeric)
    assert again["status"] == "SUCCEEDED" and json.loads(again["output"]) == {"draw": 3}, (
        f"seed 42 after the failure ended {again['status']!r}: {again.get('output')!r}"
    )

    # Deleting a STANDARD workflow is asynchronous; its role must outlive it.
    _delete_and_wait(ctx, sfn, machine)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
