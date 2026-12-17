"""intrinsic-array-range-boolean-step-fails-execution-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "intrinsic-array-range-boolean-step-fails-execution-rejected"
GROUP = "intrinsics"
SERVICES = ["stepfunctions"]

_RANGE_STATE = "BuildRange"
_EXPR = "States.ArrayRange($.first, $.last, $.step)"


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


def _workflow_role(ctx, iam) -> str:
    """A role Step Functions may assume; Pass states call nothing, so it holds no policy."""
    name = ctx.unique_name("sim2real-sfn-range-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                       "Principal": {"Service": "states.amazonaws.com"}}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return arn


def _gone(ctx, sfn, arn: str) -> None:
    """Delete the workflow, then read it until it is reported missing."""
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
            raise AssertionError(f"workflow still readable {limit:.0f}s after its delete")
        time.sleep(2)


def _workflow(ctx, sfn, role_arn: str) -> str:
    definition = {
        "StartAt": _RANGE_STATE,
        "States": {
            _RANGE_STATE: {"Type": "Pass", "Parameters": {"seq.$": _EXPR}, "Next": "Built"},
            "Built": {"Type": "Pass", "End": True},
        },
    }
    name = ctx.unique_name("sim2real-sfn-range-")
    for attempt in range(8):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn,
                type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # The service may refuse to assume a role for a few seconds after IAM creates it.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(lambda a=arn: _gone(ctx, sfn, a))
    return arn


def _finish(ctx, sfn, machine: str, document: dict) -> dict:
    """Run ``document`` through the workflow and return the execution once it has stopped."""
    started = sfn.start_execution(stateMachineArn=machine, input=json.dumps(document))
    limit = _bound(ctx, 90.0)
    deadline = time.monotonic() + limit
    while True:
        desc = sfn.describe_execution(executionArn=started["executionArn"])
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution for {document!r} still RUNNING after {limit:.0f}s")
        time.sleep(1)


def _history(sfn, execution_arn: str) -> tuple[list, list]:
    """The Pass states entered and exited, in order."""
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
    """States.ArrayRange needs a number as its step: step 2 builds [1, 3, 5] from 1 to 5, while
    the JSON boolean true as the step fails the execution with States.Runtime inside the state.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/intrinsic-functions.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    machine = _workflow(ctx, sfn, _workflow_role(ctx, iam))

    numeric = {"first": 1, "last": 5, "step": 2}
    good = _finish(ctx, sfn, machine, numeric)
    assert good["status"] == "SUCCEEDED", (
        f"step 2 ended {good['status']!r}: {good.get('error')!r} {good.get('cause')!r}"
    )
    assert json.loads(good["output"]) == {"seq": [1, 3, 5]}, (
        f"ArrayRange(1, 5, 2) gave {good['output']!r}, expected seq [1, 3, 5]"
    )

    bad = _finish(ctx, sfn, machine, {"first": 1, "last": 5, "step": True})
    got = (bad["status"], bad.get("error"))
    assert got == ("FAILED", "States.Runtime"), (
        f"a boolean step ended {got!r}, cause {bad.get('cause')!r}, output {bad.get('output')!r}; "
        "expected FAILED with States.Runtime"
    )
    cause = bad.get("cause") or ""
    assert f"'{_RANGE_STATE}'" in cause and "States.ArrayRange" in cause, (
        f"the failure cause names neither the state nor the function: {cause!r}"
    )
    entered, exited = _history(sfn, bad["executionArn"])
    assert (entered, exited) == ([_RANGE_STATE], []), (
        f"the failure must stop inside {_RANGE_STATE}; entered {entered!r}, exited {exited!r}"
    )

    again = _finish(ctx, sfn, machine, numeric)
    assert again["status"] == "SUCCEEDED" and json.loads(again["output"]) == {"seq": [1, 3, 5]}, (
        f"step 2 after the failure ended {again['status']!r}: {again.get('output')!r}"
    )

    # The role is removed only once the asynchronously deleted workflow is gone.
    _gone(ctx, sfn, machine)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
