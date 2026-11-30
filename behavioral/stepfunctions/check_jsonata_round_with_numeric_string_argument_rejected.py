"""jsonata-round-with-numeric-string-argument-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-round-with-numeric-string-argument-rejected"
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
    role = ctx.unique_name("sim2real-sfn-round-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_ASSUME_BY_STATES,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    name = ctx.unique_name("sim2real-sfn-round-")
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
    """JSONata $round given a numeric string raises States.QueryEvaluationError, while the same
    value as a number rounds half to even, at a precision and at a negative precision.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    sfn = ctx.client("stepfunctions")
    payload = {"half": 2.5, "odd_half": 3.5, "negative_half": -2.5, "pi": 3.14159,
               "hundreds": 1250, "text": "2.5"}
    definition = {
        "QueryLanguage": "JSONata",
        "StartAt": "Legal",
        "States": {
            "Legal": {
                "Type": "Pass",
                "Output": {
                    "half": "{% $round($states.input.half) %}",
                    "odd_half": "{% $round($states.input.odd_half) %}",
                    "negative_half": "{% $round($states.input.negative_half) %}",
                    "pi": "{% $round($states.input.pi, 2) %}",
                    "hundreds": "{% $round($states.input.hundreds, -2) %}",
                    "text": "{% $states.input.text %}",
                },
                "Next": "Guarded",
            },
            "Guarded": {
                "Type": "Parallel",
                "Branches": [{
                    "StartAt": "StringArgument",
                    "States": {
                        "StringArgument": {
                            "Type": "Pass",
                            "Output": "{% $round($states.input.text) %}",
                            "End": True,
                        },
                    },
                }],
                "Catch": [{
                    "ErrorEquals": ["States.QueryEvaluationError"],
                    "Output": {
                        "error": "{% $states.errorOutput.Error %}",
                        "cause": "{% $states.errorOutput.Cause %}",
                        "legal": "{% $states.input %}",
                    },
                    "Next": "Caught",
                }],
                "Next": "Rounded",
            },
            "Rounded": {"Type": "Pass", "Output": {"rounded": "{% $states.input %}"}, "End": True},
            "Caught": {"Type": "Succeed"},
        },
    }
    sm_arn = _machine(ctx, sfn, definition)

    started = sfn.start_execution(
        stateMachineArn=sm_arn, name=ctx.unique_name("round-"), input=json.dumps(payload),
    )
    execution_arn = started["executionArn"]
    ctx.on_cleanup(lambda a=execution_arn: _finish(ctx, sfn, a))
    desc = _finish(ctx, sfn, execution_arn)
    assert desc["status"] == "SUCCEEDED", (
        f"the caught error must let the execution succeed, got {desc['status']!r} "
        f"error={desc.get('error')!r} cause={desc.get('cause')!r}"
    )
    out = json.loads(desc["output"])

    # Python's round() also rounds half to even, so it states the expected values.
    legal = out.get("legal") or {}
    expected = {
        "half": round(payload["half"]),
        "odd_half": round(payload["odd_half"]),
        "negative_half": round(payload["negative_half"]),
        "pi": round(payload["pi"], 2),
        "hundreds": round(payload["hundreds"], -2),
        "text": payload["text"],
    }
    assert legal == expected, f"numeric $round must round half to even to {expected!r}, got {legal!r}"
    assert out.get("error") == "States.QueryEvaluationError", (
        f"a string argument must raise States.QueryEvaluationError, got {out.get('error')!r}"
    )

    events = _history(sfn, execution_arn)
    entered_ids = [e["id"] for e in events if "stateEnteredEventDetails" in e
                   and e["stateEnteredEventDetails"]["name"] == "StringArgument"]
    assert len(entered_ids) == 1, (
        f"the refused state must be entered exactly once, entered {len(entered_ids)} times"
    )
    cause = out.get("cause")
    assert isinstance(cause, str), f"the caught error must carry a string Cause, got {cause!r}"
    # Only the stable parts: the state, the field, the function and the signature-mismatch code.
    missing = [part for part in ("'StringArgument'", "'Output'", '"round"', "T0410")
               if part not in cause]
    assert not missing, (
        f"the cause must name the state, the field, the function and T0410; "
        f"missing {missing!r} in {cause!r}"
    )

    entered = {e["stateEnteredEventDetails"]["name"] for e in events
               if "stateEnteredEventDetails" in e}
    assert entered == {"Legal", "Guarded", "StringArgument", "Caught"}, (
        f"the refused round must route to the catcher and never reach 'Rounded'; entered {entered!r}"
    )
    exited = {e["stateExitedEventDetails"]["name"] for e in events
              if "stateExitedEventDetails" in e}
    assert "StringArgument" not in exited, (
        f"the state whose Output was refused must not exit with a result; exited {exited!r}"
    )
    types = [e["type"] for e in events]
    assert "ExecutionFailed" not in types, f"the catcher must keep the execution alive: {types!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
