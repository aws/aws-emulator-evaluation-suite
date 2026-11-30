"""map-iteration-lambda-unknown-caught-by-matching-map-catcher."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "map-iteration-lambda-unknown-caught-by-matching-map-catcher"
GROUP = "error_handling"
SERVICES = ["stepfunctions"]

_UNKNOWN = "Lambda.Unknown"
_THROTTLED = "Lambda.TooManyRequestsException"
_WHY = "item handler ended without a result"

_DEFINITION = {
    "StartAt": "EachItem",
    "States": {
        "EachItem": {
            "Type": "Map",
            "ItemsPath": "$.items",
            "MaxConcurrency": 1,
            "ItemProcessor": {
                "ProcessorConfig": {"Mode": "INLINE"},
                "StartAt": "Inspect",
                "States": {
                    "Inspect": {
                        "Type": "Choice",
                        "Choices": [{"Variable": "$.err", "IsPresent": True, "Next": "Raise"}],
                        "Default": "Keep",
                    },
                    "Keep": {"Type": "Pass", "Parameters": {"kept.$": "$.sku"}, "End": True},
                    # The iteration raises whatever error name its item carries.
                    "Raise": {"Type": "Fail", "ErrorPath": "$.err", "CausePath": "$.why"},
                },
            },
            "ResultPath": "$.results",
            "Catch": [
                {"ErrorEquals": [_THROTTLED], "ResultPath": "$.caught", "Next": "Throttled"},
                {"ErrorEquals": [_UNKNOWN], "ResultPath": "$.caught", "Next": "Unknown"},
            ],
            "Next": "AllKept",
        },
        "Throttled": {"Type": "Pass", "Parameters": {"route": "throttled", "caught.$": "$.caught"},
                      "End": True},
        "Unknown": {"Type": "Pass", "Parameters": {"route": "unknown", "caught.$": "$.caught"},
                    "End": True},
        "AllKept": {"Type": "Pass", "Parameters": {"route": "kept", "results.$": "$.results"},
                    "End": True},
    },
}


def _teardown(undo, *not_found: str):
    """A cleanup that tolerates only the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _within(ctx, cap: float, floor: float = 15.0) -> float:
    left = ctx.time_left()
    return cap if left is None else max(floor, min(cap, left - 30.0))


def _role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-sfnmapcatch-")
    trust = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                       "Principal": {"Service": "states.amazonaws.com"}}],
    })
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=trust,
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _retire(sfn, arn: str, budget_s: float) -> None:
    """Delete the machine, then read until it is gone so its role is removed after it."""
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine still readable {budget_s:.0f}s after deletion")
        time.sleep(2.0)


def _machine(ctx, sfn, role_arn: str) -> str:
    name = ctx.unique_name("sim2real-sfnmapcatch-")
    nap = 2.0
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(_DEFINITION), roleArn=role_arn,
                type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            # Only the new role's propagation delay is waited out.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(nap)
            nap = min(nap * 1.5, 10.0)
            continue
        ctx.on_cleanup(lambda a=arn: _retire(sfn, a, _within(ctx, 90.0)))
        return arn
    raise AssertionError("unreachable")


def _outcome(ctx, sfn, machine: str, items: list[dict]) -> dict:
    arn = sfn.start_execution(stateMachineArn=machine,
                              input=json.dumps({"items": items}))["executionArn"]
    ctx.on_cleanup(_teardown(lambda: sfn.stop_execution(executionArn=arn), "ExecutionDoesNotExist"))
    cap = _within(ctx, 120.0)
    deadline = time.monotonic() + cap
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] != "RUNNING":
            assert desc["status"] == "SUCCEEDED", (
                f"every path through the Map ends in a Pass state, so the execution must succeed; "
                f"got {desc['status']!r} error={desc.get('error')!r} cause={desc.get('cause')!r}"
            )
            return json.loads(desc["output"])
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING after {cap:.0f}s")
        time.sleep(1.0)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Map iteration that raises Lambda.Unknown is caught by the Map's catcher naming it, not
    by an earlier catcher naming another Lambda error, with {Error, Cause} at its ResultPath;
    the other name routes to its own catcher and a Map whose items all pass skips both.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/state-map-inline.html
    """
    sfn = ctx.client("stepfunctions")
    machine = _machine(ctx, sfn, _role(ctx))

    kept = _outcome(ctx, sfn, machine, [{"sku": "a1"}, {"sku": "b2"}])
    assert kept == {"route": "kept", "results": [{"kept": "a1"}, {"kept": "b2"}]}, (
        f"a Map whose items all pass must reach AllKept with every result in item order; got {kept!r}"
    )

    unknown = _outcome(ctx, sfn, machine,
                       [{"sku": "a1"}, {"sku": "b2", "err": _UNKNOWN, "why": _WHY}, {"sku": "c3"}])
    assert unknown == {"route": "unknown", "caught": {"Error": _UNKNOWN, "Cause": _WHY}}, (
        f"an iteration raising {_UNKNOWN} must be caught by the catcher naming it, carrying the "
        f"iteration's error and cause; got {unknown!r}"
    )

    throttled = _outcome(ctx, sfn, machine, [{"sku": "b2", "err": _THROTTLED, "why": _WHY}])
    assert throttled == {"route": "throttled", "caught": {"Error": _THROTTLED, "Cause": _WHY}}, (
        f"an iteration raising {_THROTTLED} must take the first catcher instead; got {throttled!r}"
    )
    _retire(sfn, machine, _within(ctx, 240.0, floor=60.0))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
