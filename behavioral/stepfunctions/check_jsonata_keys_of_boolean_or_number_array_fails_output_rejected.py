"""jsonata-keys-of-boolean-or-number-array-fails-output-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-keys-of-boolean-or-number-array-fails-output-rejected"
GROUP = "jsonata-functions"
SERVICES = ["stepfunctions"]

_STATE = "Names"
_EXPR = "$keys($states.input.subject)"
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
    role = ctx.unique_name("sim2real-sfn-keys-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    name = ctx.unique_name("sim2real-sfn-keys-")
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
    """JSONata $keys lists an object's keys and skips scalars inside an array, but a boolean or an
    array of numbers has no keys, so an Output field set from it fails with QueryEvaluationError.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")
    machine = _machine(ctx, sfn, iam, {
        "QueryLanguage": "JSONata",
        "StartAt": _STATE,
        "States": {_STATE: {"Type": "Pass", "Output": {"names": "{% " + _EXPR + " %}"},
                            "End": True}},
    })

    whole = _ended(ctx, sfn, machine, {"subject": {"left": 1, "right": 2}})
    assert whole["status"] == "SUCCEEDED", (
        f"an object argument must succeed, got {whole['status']!r} "
        f"error={whole.get('error')!r} cause={whole.get('cause')!r}"
    )
    names = json.loads(whole["output"]).get("names")
    assert sorted(names or []) == ["left", "right"], (
        f"$keys of an object gave {names!r}, expected the keys left and right"
    )

    mixed = _ended(ctx, sfn, machine, {"subject": [{"left": 1}, 5, "loose"]})
    assert mixed["status"] == "SUCCEEDED", (
        f"an array holding one object among scalars must succeed, got {mixed['status']!r} "
        f"error={mixed.get('error')!r} cause={mixed.get('cause')!r}"
    )
    assert json.loads(mixed["output"]) == {"names": "left"}, (
        f"$keys skipped no scalar or kept a one-key list wrapped: {mixed['output']!r}"
    )

    want = (
        "States.QueryEvaluationError",
        f"An error occurred while executing the state '{_STATE}' (entered at the event id #2). "
        f"The JSONata expression '{_EXPR}' specified for the field 'Output/names' returned "
        "nothing (undefined).",
    )
    for label, value in (("a boolean", True), ("an array of numbers", [3, 4])):
        bad = _ended(ctx, sfn, machine, {"subject": value})
        assert bad["status"] == "FAILED", (
            f"$keys of {label} must fail the execution, got {bad['status']!r} "
            f"output={bad.get('output')!r}"
        )
        got = (bad.get("error"), bad.get("cause"))
        assert got == want, f"{label}: error/cause were {got!r}, expected {want!r}"
        assert "output" not in bad, f"{label}: failed run reported {bad['output']!r}"
        kinds = _event_types(sfn, bad["executionArn"])
        assert "PassStateExited" not in kinds, f"{label}: the state exited: {kinds!r}"
        assert kinds[-1] == "ExecutionFailed", f"{label}: history ends {kinds[-1]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
