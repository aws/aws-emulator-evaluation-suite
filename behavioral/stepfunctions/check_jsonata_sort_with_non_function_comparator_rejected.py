"""jsonata-sort-with-non-function-comparator-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-sort-with-non-function-comparator-rejected"
GROUP = "jsonata"
SERVICES = ["stepfunctions"]

_ASSUME_BY_STATES = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})
_TERMINAL = {"SUCCEEDED", "FAILED", "TIMED_OUT", "ABORTED"}
# A deleted STANDARD machine reads DELETING for a while; its role must outlive it.
_DELETE_WAIT_S = 360.0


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


def _wait_s(ctx, cap: float, margin: float = 30.0) -> float:
    """A wait bounded by what the runner still allows, never below a 10 s floor."""
    left = ctx.time_left()
    if left is None:
        return cap
    return max(10.0, min(cap, left - margin))


def _gone(sfn, arn: str, budget_s: float) -> None:
    """Delete the machine and read until it no longer exists, so its role outlives it."""
    sfn.delete_state_machine(stateMachineArn=arn)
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


def _machine(ctx, sfn, definition: dict) -> str:
    """A STANDARD machine of the check's own, run by a role with no permissions at all."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-sfn-sort-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_ASSUME_BY_STATES,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    name = ctx.unique_name("sim2real-sfn-sort-")
    # A new role can be refused for a few seconds until it may be assumed.
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn, type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    ctx.on_cleanup(lambda a=arn: _gone(sfn, a, _wait_s(ctx, _DELETE_WAIT_S, 5.0)))
    return arn


def _finish(ctx, sfn, execution_arn: str) -> dict:
    """DescribeExecution once the execution reaches a terminal status."""
    budget = _wait_s(ctx, 120.0)
    deadline = time.monotonic() + budget
    while True:
        desc = sfn.describe_execution(executionArn=execution_arn)
        if desc["status"] in _TERMINAL:
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still {desc['status']!r} after {budget:.0f}s")
        time.sleep(1)


def _history(sfn, execution_arn: str) -> list:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=execution_arn)
    return [event for page in pages for event in page["events"]]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """JSONata $sort given a string where its comparator function belongs raises
    States.QueryEvaluationError, while the same array sorts numerically alone or with a lambda.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    sfn = ctx.client("stepfunctions")
    numbers = [3, 10, 1, 2]
    definition = {
        "QueryLanguage": "JSONata",
        "StartAt": "Legal",
        "States": {
            "Legal": {
                "Type": "Pass",
                "Output": {
                    "plain": "{% $sort($states.input.numbers) %}",
                    "lambda": "{% $sort($states.input.numbers, function($l, $r) { $l < $r }) %}",
                    "numbers": "{% $states.input.numbers %}",
                    "order": "{% $states.input.order %}",
                },
                "Next": "Guarded",
            },
            "Guarded": {
                "Type": "Parallel",
                "Branches": [{
                    "StartAt": "WrongComparator",
                    "States": {
                        "WrongComparator": {
                            "Type": "Pass",
                            "Output": "{% $sort($states.input.numbers, $states.input.order) %}",
                            "End": True,
                        },
                    },
                }],
                "Catch": [{
                    "ErrorEquals": ["States.QueryEvaluationError"],
                    "Output": {
                        "error": "{% $states.errorOutput.Error %}",
                        "cause": "{% $states.errorOutput.Cause %}",
                        "plain": "{% $states.input.plain %}",
                        "lambda": "{% $states.input.lambda %}",
                    },
                    "Next": "Caught",
                }],
                "Next": "Sorted",
            },
            "Sorted": {"Type": "Pass", "Output": {"sorted": "{% $states.input %}"}, "End": True},
            "Caught": {"Type": "Succeed"},
        },
    }
    sm_arn = _machine(ctx, sfn, definition)

    started = sfn.start_execution(
        stateMachineArn=sm_arn, name=ctx.unique_name("sort-"),
        input=json.dumps({"numbers": numbers, "order": "descending"}),
    )
    execution_arn = started["executionArn"]
    ctx.on_cleanup(lambda a=execution_arn: _finish(ctx, sfn, a))
    desc = _finish(ctx, sfn, execution_arn)
    assert desc["status"] == "SUCCEEDED", (
        f"the caught error must let the execution succeed, got {desc['status']!r} "
        f"error={desc.get('error')!r} cause={desc.get('cause')!r}"
    )
    out = json.loads(desc["output"])

    assert out.get("plain") == sorted(numbers), (
        f"$sort with one argument must order numbers numerically to {sorted(numbers)!r}, "
        f"got {out.get('plain')!r}"
    )
    descending = sorted(numbers, reverse=True)
    assert out.get("lambda") == descending, (
        f"$sort with a comparator returning $l < $r must yield {descending!r}, "
        f"got {out.get('lambda')!r}"
    )
    assert out.get("error") == "States.QueryEvaluationError", (
        f"a string comparator must raise States.QueryEvaluationError, got {out.get('error')!r}"
    )
    events = _history(sfn, execution_arn)
    entered_ids = [e["id"] for e in events if "stateEnteredEventDetails" in e
                   and e["stateEnteredEventDetails"]["name"] == "WrongComparator"]
    assert len(entered_ids) == 1, (
        f"the refused state must be entered exactly once, entered {len(entered_ids)} times"
    )
    cause = out.get("cause")
    assert isinstance(cause, str), f"the caught error must carry a string Cause, got {cause!r}"
    # Only the stable parts: the state, the field, the function and the signature-mismatch code.
    missing = [part for part in ("'WrongComparator'", "'Output'", '"sort"', "T0410")
               if part not in cause]
    assert not missing, (
        f"the cause must name the state, the field, the function and T0410; "
        f"missing {missing!r} in {cause!r}"
    )

    entered = {e["stateEnteredEventDetails"]["name"] for e in events
               if "stateEnteredEventDetails" in e}
    assert entered == {"Legal", "Guarded", "WrongComparator", "Caught"}, (
        f"the refused sort must route to the catcher and never reach 'Sorted'; entered {entered!r}"
    )
    exited = {e["stateExitedEventDetails"]["name"] for e in events
              if "stateExitedEventDetails" in e}
    assert "WrongComparator" not in exited, (
        f"the state whose Output was refused must not exit with a result; exited {exited!r}"
    )
    types = [e["type"] for e in events]
    assert "ExecutionFailed" not in types, f"the catcher must keep the execution alive: {types!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
