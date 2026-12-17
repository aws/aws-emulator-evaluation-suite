"""jsonata-sort-of-boolean-or-object-array-without-comparator-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-sort-of-boolean-or-object-array-without-comparator-rejected"
GROUP = "jsonata-functions"
SERVICES = ["stepfunctions"]

_STATE = "Order"
_EXPR = "$sort($states.input.items)"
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
    role = ctx.unique_name("sim2real-sfn-sort-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    name = ctx.unique_name("sim2real-sfn-sort-")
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
    """JSONata $sort with no comparator orders strings and returns a one-object array as it is, but
    an array of booleans or of several objects fails with QueryEvaluationError D3070.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")
    machine = _machine(ctx, sfn, iam, {
        "QueryLanguage": "JSONata",
        "StartAt": _STATE,
        "States": {_STATE: {"Type": "Pass", "Output": {"sorted": "{% " + _EXPR + " %}"},
                            "End": True}},
    })

    for items, want_sorted in ((["pear", "fig", "kiwi"], ["fig", "kiwi", "pear"]),
                               ([{"rank": 1}], [{"rank": 1}])):
        good = _ended(ctx, sfn, machine, {"items": items})
        assert good["status"] == "SUCCEEDED", (
            f"$sort of {items!r} must succeed, got {good['status']!r} "
            f"error={good.get('error')!r} cause={good.get('cause')!r}"
        )
        assert json.loads(good["output"]) == {"sorted": want_sorted}, (
            f"$sort of {items!r} gave {good['output']!r}, expected {want_sorted!r}"
        )

    want = (
        "States.QueryEvaluationError",
        f"An error occurred while executing the state '{_STATE}' (entered at the event id #2). "
        f"The JSONata expression '{_EXPR}' specified for the field 'Output/sorted' threw an "
        "error during evaluation. D3070: The single argument form of the sort function can only "
        "be applied to an array of strings or an array of numbers.  Use the second argument to "
        "specify a comparison function",
    )
    for label, items in (("booleans", [True, False]), ("objects", [{"rank": 2}, {"rank": 1}])):
        bad = _ended(ctx, sfn, machine, {"items": items})
        assert bad["status"] == "FAILED", (
            f"$sort of an array of {label} must fail the execution, got {bad['status']!r} "
            f"output={bad.get('output')!r}"
        )
        got = (bad.get("error"), bad.get("cause"))
        assert got == want, f"array of {label}: error/cause were {got!r}, expected {want!r}"
        assert "output" not in bad, f"array of {label}: failed run reported {bad['output']!r}"
        kinds = _event_types(sfn, bad["executionArn"])
        assert "PassStateExited" not in kinds, f"array of {label}: the state exited: {kinds!r}"
        assert kinds[-1] == "ExecutionFailed", f"array of {label}: history ends {kinds[-1]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
