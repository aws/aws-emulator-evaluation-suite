"""jsonata-sqrt-of-a-negative-number-fails-execution-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-sqrt-of-a-negative-number-fails-execution-rejected"
GROUP = "jsonata_functions"
SERVICES = ["stepfunctions"]

_TERMINAL = ("SUCCEEDED", "FAILED", "TIMED_OUT", "ABORTED")
_STATE = "Root"
_EXPR = "$sqrt($states.input.n)"

def _bounded(ctx, cap_s: float) -> float:
    """A wait no longer than ``cap_s`` and never past what the runner leaves the check."""
    left = ctx.time_left()
    return cap_s if left is None else max(10.0, min(cap_s, left - 25.0))


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _retire_machine(ctx, sfn, arn: str) -> None:
    """Delete the machine and poll until it no longer describes as ACTIVE, before its role goes."""
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
            return
        raise
    stop = time.monotonic() + _bounded(ctx, 40.0)
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        # Every execution has ended, so a DELETING machine runs nothing that assumes the role.
        if status == "DELETING":
            return
        if time.monotonic() > stop:
            raise AssertionError(f"deleted state machine still reads {status!r}")
        time.sleep(2)


def _machine(ctx, sfn, output) -> str:
    """A STANDARD JSONata machine, a Pass state then Succeed, under a permissionless role."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-sfnsqrt-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                       "Principal": {"Service": "states.amazonaws.com"}}],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    definition = {
        "QueryLanguage": "JSONata",
        "StartAt": _STATE,
        "States": {_STATE: {"Type": "Pass", "Output": output, "Next": "Done"},
                   "Done": {"Type": "Succeed"}},
    }
    name = ctx.unique_name("sim2real-sfnsqrt-")
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn,
                type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            # A fresh role is not assumable by Step Functions until IAM has propagated it.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
            continue
        ctx.on_cleanup(lambda a=arn: _retire_machine(ctx, sfn, a))
        return arn
    raise AssertionError("the execution role was never accepted")


def _finish(ctx, sfn, machine: str, payload: dict) -> tuple[dict, list]:
    """Start one execution, poll it to a terminal status, and return it with its history types."""
    run_arn = sfn.start_execution(
        stateMachineArn=machine, name=ctx.unique_name("run-"), input=json.dumps(payload),
    )["executionArn"]
    stop = time.monotonic() + _bounded(ctx, 120.0)
    while True:
        desc = sfn.describe_execution(executionArn=run_arn)
        if desc["status"] in _TERMINAL:
            break
        if time.monotonic() > stop:
            raise AssertionError(f"execution still {desc['status']!r} at its deadline")
        time.sleep(1)
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=run_arn)
    return desc, [e for page in pages for e in page["events"]]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """JSONata $sqrt of a negative number fails the execution with States.QueryEvaluationError and
    the D3060 cause, no output and no state exit, while the same state roots a positive number.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    sfn = ctx.client("stepfunctions")
    machine = _machine(ctx, sfn, "{% " + _EXPR + " %}")

    good, _ = _finish(ctx, sfn, machine, {"n": 6.25})
    assert good["status"] == "SUCCEEDED", (
        f"$sqrt(6.25) ended {good['status']!r}: cause={good.get('cause')!r}"
    )
    assert json.loads(good["output"]) == 2.5, f"$sqrt(6.25) gave {good['output']!r}, expected 2.5"

    bad, events = _finish(ctx, sfn, machine, {"n": -9})
    expected_cause = (
        f"An error occurred while executing the state '{_STATE}' (entered at the event id #2). "
        f"The JSONata expression '{_EXPR}' specified for the field 'Output' threw an error "
        "during evaluation. D3060: The sqrt function cannot be applied to a negative number: -9"
    )
    got = (bad["status"], bad.get("error"), bad.get("cause"))
    assert got == ("FAILED", "States.QueryEvaluationError", expected_cause), (
        f"$sqrt(-9) gave {got!r}"
    )
    assert "output" not in bad, f"the failed execution carried output {bad.get('output')!r}"
    kinds = [e["type"] for e in events]
    assert kinds == ["ExecutionStarted", "PassStateEntered", "EvaluationFailed", "ExecutionFailed"], (
        f"history of the failed $sqrt execution was {kinds!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
