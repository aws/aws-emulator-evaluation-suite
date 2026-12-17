"""intrinsic-array-length-number-routes-a-choice-numerically."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "intrinsic-array-length-number-routes-a-choice-numerically"
GROUP = "intrinsics"
SERVICES = ["stepfunctions"]

_FINAL = ("SUCCEEDED", "FAILED", "TIMED_OUT", "ABORTED")
_PROBE = "Measure"


def _guarded(undo, *absent: str):
    """Run ``undo``; only the listed not-found codes count as already gone, anything else raises."""

    def call() -> None:
        try:
            undo()
        except ClientError as err:
            if err.response["Error"]["Code"] not in absent:
                raise

    return call


def _budget(ctx, ceiling: float) -> float:
    remaining = ctx.time_left()
    return ceiling if remaining is None else max(40.0, min(ceiling, remaining - 40.0))


def _assumable_role(ctx) -> str:
    """A role only Step Functions may assume; Pass states reach no other service."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-sfn-len-")
    doc = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"Service": "states.amazonaws.com"}}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(doc),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_guarded(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    return arn


def _gone(ctx, sfn, machine: str, ceiling: float = 50.0) -> None:
    """Delete the machine, then read it until it is no longer found, so its role outlives it."""
    _guarded(lambda: sfn.delete_state_machine(stateMachineArn=machine),
             "StateMachineDoesNotExist")()
    limit = _budget(ctx, ceiling)
    stop = time.monotonic() + limit
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=machine)
        except ClientError as err:
            if err.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > stop:
            raise AssertionError(f"state machine still described {limit:.0f}s after deletion")
        time.sleep(2)


def _deploy(ctx, sfn, role_arn: str, definition: dict) -> str:
    name = ctx.unique_name("sim2real-sfn-len-")
    for attempt in range(9):
        try:
            machine = sfn.create_state_machine(
                name=name, roleArn=role_arn, type="STANDARD",
                definition=json.dumps(definition),
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as err:
            # A just-created role can take a few seconds before the service may assume it.
            if err.response["Error"]["Code"] != "AccessDeniedException" or attempt == 8:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(lambda m=machine: _gone(ctx, sfn, m))
    return machine


def _outcome(ctx, sfn, machine: str, document: dict) -> dict:
    """Start one execution and describe it once it reaches a final status."""
    execution = sfn.start_execution(stateMachineArn=machine,
                                    input=json.dumps(document))["executionArn"]
    limit = _budget(ctx, 90.0)
    stop = time.monotonic() + limit
    while True:
        seen = sfn.describe_execution(executionArn=execution)
        if seen["status"] in _FINAL:
            return seen
        if time.monotonic() > stop:
            raise AssertionError(f"execution still {seen['status']!r} after {limit:.0f}s")
        time.sleep(1)


def _entered(sfn, execution: str) -> list:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=execution)
    return [event["stateEnteredEventDetails"]["name"] for page in pages
            for event in page["events"] if "stateEnteredEventDetails" in event]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """States.ArrayLength yields a JSON number that a Choice state compares numerically: three
    records route to the numeric branch, never to a string match on "3", and two route to Default.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/intrinsic-functions.html
    """
    sfn = ctx.client("stepfunctions")
    machine = _deploy(ctx, sfn, _assumable_role(ctx), {
        "StartAt": _PROBE,
        "States": {
            _PROBE: {
                "Type": "Pass",
                "Parameters": {"count.$": "States.ArrayLength($.records)"},
                "ResultPath": "$.measure",
                "Next": "Route",
            },
            "Route": {
                "Type": "Choice",
                "Choices": [
                    {"Variable": "$.measure.count", "StringEquals": "3", "Next": "AsText"},
                    {"Variable": "$.measure.count", "NumericEquals": 3, "Next": "Three"},
                ],
                "Default": "Other",
            },
            "AsText": {"Type": "Pass", "Result": "text", "ResultPath": "$.branch", "End": True},
            "Three": {"Type": "Pass", "Result": "three", "ResultPath": "$.branch", "End": True},
            "Other": {"Type": "Pass", "Result": "other", "ResultPath": "$.branch", "End": True},
        },
    })

    cases = (
        ([{"sku": "a"}, {"sku": "b"}, {"sku": "c"}], 3, "three", "Three"),
        (["x", ["y", "z"]], 2, "other", "Other"),
    )
    for records, count, branch, state in cases:
        done = _outcome(ctx, sfn, machine, {"records": records})
        assert done["status"] == "SUCCEEDED", (
            f"{len(records)} records ended {done['status']!r}: cause={done.get('cause')!r}"
        )
        out = json.loads(done["output"])
        assert out["measure"] == {"count": count} and type(out["measure"]["count"]) is int, (
            f"ArrayLength of {records!r} gave {out['measure']!r}, expected the number {count}"
        )
        assert out["branch"] == branch, (
            f"a count of {count} took branch {out['branch']!r}, expected {branch!r}"
        )
        assert out["records"] == records, f"the input records changed: {out['records']!r}"
        path = _entered(sfn, done["executionArn"])
        assert path == [_PROBE, "Route", state], (
            f"a count of {count} entered {path!r}, expected {[_PROBE, 'Route', state]!r}"
        )

    # A STANDARD machine is deleted asynchronously; the role is removed only once it is gone.
    _gone(ctx, sfn, machine, 240.0)
    try:
        sfn.start_execution(stateMachineArn=machine, input="{}")
    except ClientError as err:
        refused = (err.response["Error"]["Code"], err.response["Error"]["Message"])
    else:
        raise AssertionError("StartExecution on the deleted state machine was accepted")
    assert refused == ("StateMachineDoesNotExist", f"State Machine Does Not Exist: '{machine}'"), (
        f"StartExecution on the deleted state machine answered {refused!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
