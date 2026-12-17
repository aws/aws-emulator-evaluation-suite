"""jsonata-join-with-number-separator-or-boolean-part-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-join-with-number-separator-or-boolean-part-rejected"
GROUP = "jsonata-functions"
SERVICES = ["stepfunctions"]

_STATE = "Glue"
_EXPR = "$join($states.input.parts, $states.input.sep)"
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}


def _budget(ctx, floor_s: float = 20.0) -> float:
    """Seconds a wait may use: what the runner leaves less a margin, never under ``floor_s``."""
    left = ctx.time_left()
    if left is None:
        return 120.0
    return max(floor_s, left - 30.0)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes mean the thing is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_machine(ctx, sfn, arn: str) -> None:
    """Delete the machine, then read it until it is gone or DELETING; every execution has ended,
    so nothing assumes the role once the delete is accepted."""
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
            raise
    deadline = time.monotonic() + _budget(ctx, 10.0)
    while True:
        try:
            if sfn.describe_state_machine(stateMachineArn=arn)["status"] == "DELETING":
                return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("state machine still readable after its delete")
        time.sleep(2)


def _machine(ctx, sfn, iam, definition: dict) -> str:
    """A STANDARD machine under a role of its own that carries no permissions."""
    role = ctx.unique_name("sim2real-sfn-join-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    name = ctx.unique_name("sim2real-sfn-join-")
    delay = 2.0
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn,
                type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # A fresh role can take a few seconds before Step Functions may assume it.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 16.0)
    ctx.on_cleanup(lambda a=arn: _drop_machine(ctx, sfn, a))
    return arn


def _ended(ctx, sfn, machine: str, payload: dict) -> dict:
    """Start one execution and return DescribeExecution once it is no longer RUNNING."""
    started = sfn.start_execution(
        stateMachineArn=machine, name=ctx.unique_name("x-"), input=json.dumps(payload),
    )
    deadline = time.monotonic() + _budget(ctx)
    while True:
        seen = sfn.describe_execution(executionArn=started["executionArn"])
        if seen["status"] != "RUNNING":
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING when the wait ran out: {seen['status']!r}")
        time.sleep(1)


def _event_types(sfn, execution_arn: str) -> list:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=execution_arn)
    return [event["type"] for page in pages for event in page["events"]]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """JSONata $join takes an array of strings or one bare string with a string separator; a number
    separator fails with T0410 and a boolean among the strings with T0412, both QueryEvaluationError.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")
    machine = _machine(ctx, sfn, iam, {
        "QueryLanguage": "JSONata",
        "StartAt": _STATE,
        "States": {_STATE: {"Type": "Pass", "Output": {"text": "{% " + _EXPR + " %}"},
                            "End": True}},
    })

    for parts, want_text in ((["north", "gate"], "north-gate"), ("solo", "solo")):
        good = _ended(ctx, sfn, machine, {"parts": parts, "sep": "-"})
        assert good["status"] == "SUCCEEDED", (
            f"$join of {parts!r} with '-' must succeed, got {good['status']!r} "
            f"error={good.get('error')!r} cause={good.get('cause')!r}"
        )
        assert json.loads(good["output"]) == {"text": want_text}, (
            f"$join of {parts!r} with '-' gave {good['output']!r}, expected {want_text!r}"
        )

    lead = (
        f"An error occurred while executing the state '{_STATE}' (entered at the event id #2). "
        f"The JSONata expression '{_EXPR}' specified for the field 'Output/text' threw an error "
        "during evaluation. "
    )
    cases = (
        ("a number separator", {"parts": ["north", "gate"], "sep": 5},
         lead + 'T0410: Argument 2 of function "join" does not match function signature'),
        ("a boolean among the strings", {"parts": ["north", True], "sep": "-"},
         lead + 'T0412: Argument 1 of function "join" must be an array of "strings"'),
    )
    for label, payload, cause in cases:
        bad = _ended(ctx, sfn, machine, payload)
        assert bad["status"] == "FAILED", (
            f"$join with {label} must fail the execution, got {bad['status']!r} "
            f"output={bad.get('output')!r}"
        )
        got = (bad.get("error"), bad.get("cause"))
        want = ("States.QueryEvaluationError", cause)
        assert got == want, f"{label}: error/cause were {got!r}, expected {want!r}"
        assert "output" not in bad, f"{label}: failed run reported {bad['output']!r}"
        kinds = _event_types(sfn, bad["executionArn"])
        assert "PassStateExited" not in kinds, f"{label}: the state exited: {kinds!r}"
        assert kinds[-1] == "ExecutionFailed", f"{label}: history ends {kinds[-1]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
