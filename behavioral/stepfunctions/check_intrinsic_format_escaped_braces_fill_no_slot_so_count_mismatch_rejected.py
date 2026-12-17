"""intrinsic-format-escaped-braces-fill-no-slot-so-count-mismatch-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "intrinsic-format-escaped-braces-fill-no-slot-so-count-mismatch-rejected"
GROUP = "intrinsics"
SERVICES = ["stepfunctions"]

# Each case is one Pass state; the Choice in front routes an execution to it by $.case.
_LITERAL = "States.Format('\\{\\}')"
_MIXED = "States.Format('\\{\\}{}', $.word)"
_SHORT = "States.Format('{}\\{\\}')"
_SURPLUS = "States.Format('\\{\\}', $.word)"
_CASES = {"Literal": _LITERAL, "Mixed": _MIXED, "Short": _SHORT, "Surplus": _SURPLUS}
_COUNT_RULE = (
    "Invalid arguments in States.Format: number of arguments do not match the occurrences of {}."
)
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _deadline(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    budget = cap_s if left is None else min(cap_s, max(left - 20.0, 5.0))
    return time.monotonic() + budget


def _delete_machine(ctx, sfn, machine_arn: str) -> None:
    """Delete the machine and wait until it is DELETING or gone, so its role outlives it."""
    sfn.delete_state_machine(stateMachineArn=machine_arn)
    end = _deadline(ctx, 60.0)
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=machine_arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if status == "DELETING":
            return
        if time.monotonic() > end:
            raise AssertionError(f"state machine is still {status!r} after its delete")
        time.sleep(1)


def _stop_if_running(sfn, execution_arn: str) -> None:
    if sfn.describe_execution(executionArn=execution_arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=execution_arn, error="sim2real.cleanup")


def _create_machine(ctx, sfn, role_arn: str) -> str:
    """A STANDARD machine routing on $.case; retries only while the new role's trust propagates."""
    states = {"Route": {"Type": "Choice", "Choices": [
        {"Variable": "$.case", "StringEquals": state, "Next": state} for state in _CASES]}}
    for state, expression in _CASES.items():
        states[state] = {"Type": "Pass", "Parameters": {"text.$": expression}, "End": True}
    definition = json.dumps({"StartAt": "Route", "States": states})
    name = ctx.unique_name("sim2real-fmt-esc-")
    for attempt in range(8):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=definition, roleArn=role_arn, type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))
            continue
        ctx.on_cleanup(_teardown(lambda a=arn: _delete_machine(ctx, sfn, a),
                                 "StateMachineDoesNotExist"))
        return arn
    raise AssertionError("unreachable")


def _execute(ctx, sfn, machine_arn: str, payload: dict) -> dict:
    """Start one execution and poll DescribeExecution until it leaves RUNNING."""
    execution_arn = sfn.start_execution(
        stateMachineArn=machine_arn, input=json.dumps(payload))["executionArn"]
    ctx.on_cleanup(_teardown(lambda e=execution_arn: _stop_if_running(sfn, e),
                             "ExecutionDoesNotExist"))
    end = _deadline(ctx, 120.0)
    while True:
        desc = sfn.describe_execution(executionArn=execution_arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > end:
            raise AssertionError(f"execution for case {payload['case']!r} is still RUNNING")
        time.sleep(1)


def _events(sfn, execution_arn: str) -> list:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=execution_arn)
    return [event for page in pages for event in page["events"]]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An escaped \\{\\} in a States.Format template is literal text, not a slot: it renders as {}
    with no argument, while a template whose bare {} count differs from the arguments fails the
    execution with States.Runtime and the count rule as its cause.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/intrinsic-functions.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    role = ctx.unique_name("sim2real-fmt-esc-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Description="sim2real Pass-only state machine role",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    machine = _create_machine(ctx, sfn, role_arn)
    word = ctx.unique_name("w-")

    literal = _execute(ctx, sfn, machine, {"case": "Literal", "word": word})
    assert literal["status"] == "SUCCEEDED", (
        f"{_LITERAL} with no argument ended {literal['status']!r}: "
        f"error={literal.get('error')!r} cause={literal.get('cause')!r}"
    )
    assert json.loads(literal["output"]) == {"text": "{}"}, (
        f"{_LITERAL} rendered {literal['output']!r}, expected the literal text {{}}"
    )

    mixed = _execute(ctx, sfn, machine, {"case": "Mixed", "word": word})
    assert mixed["status"] == "SUCCEEDED", (
        f"{_MIXED} with one argument ended {mixed['status']!r}: "
        f"error={mixed.get('error')!r} cause={mixed.get('cause')!r}"
    )
    assert json.loads(mixed["output"]) == {"text": "{}" + word}, (
        f"{_MIXED} rendered {mixed['output']!r}, expected the literal {{}} then the argument"
    )

    for state, expression in (("Short", _SHORT), ("Surplus", _SURPLUS)):
        failed = _execute(ctx, sfn, machine, {"case": state, "word": word})
        assert failed["status"] == "FAILED", (
            f"{expression} ended {failed['status']!r} with output {failed.get('output')!r}"
        )
        events = _events(sfn, failed["executionArn"])
        entered = [e["id"] for e in events if e["type"] == "PassStateEntered"
                   and e["stateEnteredEventDetails"]["name"] == state]
        assert len(entered) == 1, f"{state}: PassStateEntered ids {entered!r}, expected one"
        got = (failed.get("error"), failed.get("cause"))
        want = (
            "States.Runtime",
            f"An error occurred while executing the state '{state}' (entered at the event id "
            f"#{entered[0]}). There was an error while evaluating the intrinsic function: "
            f"{expression}. {_COUNT_RULE}",
        )
        assert got == want, f"{expression}: error and cause {got!r}, expected {want!r}"
        assert failed.get("output") is None, f"{expression}: produced {failed.get('output')!r}"
        kinds = [e["type"] for e in events]
        assert "PassStateExited" not in kinds, f"{expression}: the Pass state exited: {kinds!r}"
        assert kinds[-1] == "ExecutionFailed", f"{expression}: history ends with {kinds[-1]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
