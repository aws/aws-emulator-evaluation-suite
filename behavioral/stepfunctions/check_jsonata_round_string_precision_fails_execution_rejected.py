"""jsonata-round-string-precision-fails-execution-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-round-string-precision-fails-execution-rejected"
GROUP = "jsonata"
SERVICES = ["stepfunctions"]

_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})
_DONE = {"SUCCEEDED", "FAILED", "TIMED_OUT", "ABORTED"}
# A deleted STANDARD machine can stay listed for minutes; the role it runs as must outlive it.
_DELETE_WAIT_S = 360.0
_INPUT = {"ratio": 2.71828, "places": 3, "placesText": "3"}
_REFUSED_EXPR = "$round($states.input.ratio, $states.input.placesText)"
_DEFINITION = {
    "QueryLanguage": "JSONata",
    "StartAt": "Numeric",
    "States": {
        "Numeric": {
            "Type": "Pass",
            "Output": {
                "places": "{% $round($states.input.ratio, $states.input.places) %}",
                "castPlaces": (
                    "{% $round($states.input.ratio, $number($states.input.placesText)) %}"
                ),
                "placesText": "{% $states.input.placesText %}",
            },
            "Next": "Shield",
        },
        "Shield": {
            "Type": "Parallel",
            "Branches": [{
                "StartAt": "StringPrecision",
                "States": {
                    "StringPrecision": {
                        "Type": "Pass",
                        "Output": "{% " + _REFUSED_EXPR + " %}",
                        "End": True,
                    },
                },
            }],
            "Catch": [{
                "ErrorEquals": ["States.QueryEvaluationError"],
                "Output": {
                    "error": "{% $states.errorOutput.Error %}",
                    "cause": "{% $states.errorOutput.Cause %}",
                    "before": "{% $states.input %}",
                },
                "Next": "Handled",
            }],
            "Next": "Unreached",
        },
        "Unreached": {"Type": "Pass", "End": True},
        "Handled": {"Type": "Succeed"},
    },
}


def _swallow(undo, *gone_codes: str):
    """Run ``undo`` in cleanup; only the resource's own not-found codes are taken as gone."""

    def run_it() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return run_it


def _bounded(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(10.0, min(cap_s, left - 20.0))


def _delete_machine(ctx, sfn, arn: str) -> None:
    """Delete the machine, then read until it is gone so the role it runs as outlives it."""
    sfn.delete_state_machine(stateMachineArn=arn)
    limit = _bounded(ctx, _DELETE_WAIT_S)
    deadline = time.monotonic() + limit
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine still listed {limit:.0f}s after DeleteStateMachine")
        time.sleep(2)


def _settle(ctx, sfn, execution_arn: str) -> dict:
    """DescribeExecution polled until the run is in a terminal status."""
    limit = _bounded(ctx, 120.0)
    deadline = time.monotonic() + limit
    while True:
        desc = sfn.describe_execution(executionArn=execution_arn)
        if desc["status"] in _DONE:
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still {desc['status']!r} after {limit:.0f}s")
        time.sleep(1)


def _stop_if_running(ctx, sfn, execution_arn: str) -> None:
    if sfn.describe_execution(executionArn=execution_arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=execution_arn)
    _settle(ctx, sfn, execution_arn)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """JSONata $round given its precision as a numeric string fails the state with
    States.QueryEvaluationError and a T0410 cause naming argument 2, while a number precision rounds.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")

    role = ctx.unique_name("sim2real-sfn-rprec-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_swallow(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))

    name = ctx.unique_name("sim2real-sfn-rprec-")
    # A role IAM just created may not be assumable by Step Functions for a few seconds.
    for attempt in range(10):
        try:
            machine_arn = sfn.create_state_machine(
                name=name, definition=json.dumps(_DEFINITION), roleArn=role_arn,
                type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    ctx.on_cleanup(lambda a=machine_arn: _delete_machine(ctx, sfn, a))

    execution_arn = sfn.start_execution(
        stateMachineArn=machine_arn, name=ctx.unique_name("rprec-"), input=json.dumps(_INPUT),
    )["executionArn"]
    ctx.on_cleanup(lambda a=execution_arn: _stop_if_running(ctx, sfn, a))

    desc = _settle(ctx, sfn, execution_arn)
    assert desc["status"] == "SUCCEEDED", (
        f"the catcher must let the execution succeed, got {desc['status']!r} "
        f"error={desc.get('error')!r} cause={desc.get('cause')!r}"
    )
    out = json.loads(desc["output"])

    # Python's round() rounds half to even as JSONata's $round does.
    control = {"places": round(_INPUT["ratio"], _INPUT["places"]),
               "castPlaces": round(_INPUT["ratio"], int(_INPUT["placesText"])),
               "placesText": _INPUT["placesText"]}
    assert out.get("before") == control, (
        f"numeric precisions must round to {control!r} before the refused state, got "
        f"{out.get('before')!r}"
    )

    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=execution_arn)
    events = [e for page in pages for e in page["events"]]
    entered = [(e["id"], e["stateEnteredEventDetails"]["name"]) for e in events
               if "stateEnteredEventDetails" in e]
    refused_ids = [i for i, n in entered if n == "StringPrecision"]
    assert len(refused_ids) == 1, f"StringPrecision must be entered once; entered {entered!r}"

    expected_cause = (
        f"An error occurred while executing the state 'StringPrecision' (entered at the event id "
        f"#{refused_ids[0]}). The JSONata expression '{_REFUSED_EXPR}' specified for the field "
        f"'Output' threw an error during evaluation. T0410: Argument 2 of function \"round\" does not "
        f"match function signature"
    )
    got = (out.get("error"), out.get("cause"))
    assert got == ("States.QueryEvaluationError", expected_cause), (
        f"a string $round precision must raise {('States.QueryEvaluationError', expected_cause)!r}, "
        f"got {got!r}"
    )

    names = [n for _, n in entered]
    assert names == ["Numeric", "Shield", "StringPrecision", "Handled"], (
        f"the refusal must route to the catcher and never reach 'Unreached'; entered {names!r}"
    )
    exited = [e["stateExitedEventDetails"]["name"] for e in events if "stateExitedEventDetails" in e]
    assert "StringPrecision" not in exited, (
        f"the state whose Output was refused must not exit with a result; exited {exited!r}"
    )
    assert "ExecutionFailed" not in [e["type"] for e in events], (
        "a caught States.QueryEvaluationError must not fail the execution"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
