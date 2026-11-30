"""jsonata-parse-non-string-argument-fails-execution-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-parse-non-string-argument-fails-execution-rejected"
GROUP = "jsonata"
SERVICES = ["stepfunctions"]

_STATE = "Decode"
_EXPR = "$parse($states.input.doc)"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_s(ctx, cap: float) -> float:
    """A wait bound taken from the check's remaining budget, never below a floor."""
    left = ctx.time_left()
    return max(20.0, min(cap, (left if left is not None else cap) - 30.0))


def _drop_machine(sfn, arn: str, budget_s: float) -> None:
    """Delete the state machine and wait until it is gone, so its role outlives it."""
    sfn.delete_state_machine(stateMachineArn=arn)
    stop = time.monotonic() + budget_s
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > stop:
            raise AssertionError(f"state machine still present {budget_s:.0f}s after its delete")
        time.sleep(2)


def _release_role(iam, sfn, role: str, machines: list) -> None:
    """Delete the role only once no machine that uses it is still described, deleting or not."""
    for arn in machines:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                continue
            raise
        raise AssertionError("role kept: a state machine that uses it has not finished deleting")
    try:
        iam.delete_role(RoleName=role)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _standard_machine(ctx, definition: dict) -> str:
    """A STANDARD machine on a fresh trust-only role; retries while the role propagates."""
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    role = ctx.unique_name("sim2real-sfn-parse-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    machines: list = []
    ctx.on_cleanup(lambda r=role, m=machines: _release_role(iam, sfn, r, m))
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=ctx.unique_name("sim2real-sfn-parse-"), definition=json.dumps(definition),
                roleArn=role_arn, type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    machines.append(arn)
    ctx.on_cleanup(_teardown(
        lambda a=arn: sfn.delete_state_machine(stateMachineArn=a), "StateMachineDoesNotExist"))
    return arn


def _run_to_end(ctx, sm_arn: str, payload: dict) -> dict:
    """Start one execution and poll DescribeExecution until it leaves RUNNING."""
    sfn = ctx.client("stepfunctions")
    ex = sfn.start_execution(stateMachineArn=sm_arn, input=json.dumps(payload))["executionArn"]
    stop = time.monotonic() + _wait_s(ctx, 120.0)
    while True:
        desc = sfn.describe_execution(executionArn=ex)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > stop:
            raise AssertionError(f"execution with input {payload!r} still RUNNING at the deadline")
        time.sleep(1)


def _event_types(ctx, ex_arn: str) -> list:
    """Every history event type of the execution, oldest first."""
    sfn = ctx.client("stepfunctions")
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=ex_arn)
    return [e["type"] for page in pages for e in page["events"]]


@tags(
    "axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """$parse given a number or an object instead of a JSON string fails the execution with
    States.QueryEvaluationError (T0410 signature mismatch); the same value as a string parses.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    definition = {
        "QueryLanguage": "JSONata", "StartAt": _STATE,
        "States": {
            _STATE: {"Type": "Pass", "Output": {"v": "{% " + _EXPR + " %}"}, "Next": "Done"},
            "Done": {"Type": "Succeed"},
        },
    }
    sm_arn = _standard_machine(ctx, definition)

    # Legal neighbours first: the same values, serialized, parse back to themselves.
    for text, want in (('{"k":[1,2]}', {"k": [1, 2]}), ("42", 42)):
        ok = _run_to_end(ctx, sm_arn, {"doc": text})
        assert ok["status"] == "SUCCEEDED", (
            f"$parse of the string {text!r} ended {ok['status']!r}: {ok.get('cause')!r}"
        )
        got = json.loads(ok["output"])
        assert got == {"v": want}, f"$parse({text!r}) produced {got!r}, expected {{'v': {want!r}}}"

    expected_cause = (
        f"An error occurred while executing the state '{_STATE}' (entered at the event id #2). "
        f"The JSONata expression '{_EXPR}' specified for the field 'Output/v' threw an error "
        'during evaluation. T0410: Argument 1 of function "parse" does not match function '
        "signature"
    )
    for wrong in (42, {"k": [1, 2]}):
        bad = _run_to_end(ctx, sm_arn, {"doc": wrong})
        got = (bad["status"], bad.get("error"), bad.get("cause"))
        assert got == ("FAILED", "States.QueryEvaluationError", expected_cause), (
            f"$parse of a non-string {type(wrong).__name__} gave {got!r}"
        )
        assert "output" not in bad, f"a failed execution carried output {bad.get('output')!r}"
        events = _event_types(ctx, bad["executionArn"])
        assert events[-1] == "ExecutionFailed", f"history ends with {events[-1]!r}, not ExecutionFailed"
        leaked = [t for t in events if t in ("PassStateExited", "SucceedStateEntered")]
        assert not leaked, f"the failing Pass state still advanced the workflow: {leaked!r}"
    # Deleting proves the machine goes away; its role is released only after that.
    _drop_machine(ctx.client("stepfunctions"), sm_arn, _wait_s(ctx, 240.0))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
