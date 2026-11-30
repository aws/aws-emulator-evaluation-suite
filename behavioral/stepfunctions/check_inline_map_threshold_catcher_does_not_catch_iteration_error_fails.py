"""inline-map-threshold-catcher-does-not-catch-iteration-error-fails."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "inline-map-threshold-catcher-does-not-catch-iteration-error-fails"
GROUP = "error-handling"
SERVICES = ["stepfunctions"]

_THRESHOLD = "States.ExceedToleratedFailureThreshold"
_ITEM_ERROR = "CrateCracked"
_ITEM_CAUSE = "crate failed inspection"
# A deleted state machine reads DELETING for a while before it is gone.
_DELETE_WAIT_S = 360.0
_CRATES = [{"crate": "c-1", "sound": True}, {"crate": "c-2", "sound": False}]


def _definition(catch_on: str) -> dict:
    return {
        "StartAt": "Inspect",
        "States": {
            "Inspect": {
                "Type": "Map",
                "ItemsPath": "$.crates",
                "MaxConcurrency": 1,
                "ToleratedFailureCount": 1,
                "ItemProcessor": {
                    "ProcessorConfig": {"Mode": "INLINE"},
                    "StartAt": "Sound",
                    "States": {
                        "Sound": {
                            "Type": "Choice",
                            "Choices": [{"Variable": "$.sound", "BooleanEquals": True, "Next": "Keep"}],
                            "Default": "Crack",
                        },
                        "Keep": {"Type": "Pass", "End": True},
                        "Crack": {"Type": "Fail", "Error": _ITEM_ERROR, "Cause": _ITEM_CAUSE},
                    },
                },
                "Catch": [{"ErrorEquals": [catch_on], "ResultPath": "$.caught", "Next": "Salvaged"}],
                "ResultPath": "$.inspected",
                "End": True,
            },
            "Salvaged": {"Type": "Pass", "End": True},
        },
    }


def _secs(ctx, reserve_s: float, floor_s: float) -> float:
    left = ctx.time_left()
    left = 240.0 if left is None else left
    return max(floor_s, left - reserve_s)


def _quiet_if_gone(fn, *gone: str):
    """Teardown that passes only the resource's own not-found codes."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _purge_machine(ctx, sfn, arn: str) -> None:
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + min(_DELETE_WAIT_S, _secs(ctx, 5.0, 10.0))
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("a deleted state machine was still describable")
        time.sleep(2)


def _machine(ctx, sfn, role_arn: str, catch_on: str) -> str:
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=ctx.unique_name("sim2real-crate-sm-"), definition=json.dumps(_definition(catch_on)),
                roleArn=role_arn, tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # Step Functions refuses a role it cannot assume yet; that is IAM propagation.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_quiet_if_gone(lambda a=arn: _purge_machine(ctx, sfn, a), "StateMachineDoesNotExist"))
    return arn


def _halt(sfn, arn: str) -> None:
    if sfn.describe_execution(executionArn=arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=arn)


def _inspect(ctx, sfn, sm_arn: str) -> tuple:
    arn = sfn.start_execution(stateMachineArn=sm_arn, input=json.dumps({"crates": _CRATES}))["executionArn"]
    ctx.on_cleanup(_quiet_if_gone(lambda a=arn: _halt(sfn, a), "ExecutionDoesNotExist"))
    deadline = time.monotonic() + _secs(ctx, 30.0, 15.0)
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] != "RUNNING":
            break
        if time.monotonic() > deadline:
            raise AssertionError("the inspection execution never finished")
        time.sleep(1)
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=arn)
    return desc, [event for page in pages for event in page["events"]]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """An inline Map's failed iteration surfaces as its own error, so a catcher naming
    States.ExceedToleratedFailureThreshold does not catch it and the execution fails.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
    """
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")

    role_name = ctx.unique_name("sim2real-crate-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_quiet_if_gone(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    threshold_sm = _machine(ctx, sfn, role_arn, _THRESHOLD)
    item_sm = _machine(ctx, sfn, role_arn, _ITEM_ERROR)

    # The control: the same failing crate meets a catcher naming the iteration's own error.
    ok, ok_events = _inspect(ctx, sfn, item_sm)
    assert ok["status"] == "SUCCEEDED", f"the item-error catcher run ended {ok['status']!r}"
    assert json.loads(ok["output"])["caught"] == {"Error": _ITEM_ERROR, "Cause": _ITEM_CAUSE}, (
        f"the catcher naming {_ITEM_ERROR!r} recorded {ok.get('output')!r}"
    )

    bad, events = _inspect(ctx, sfn, threshold_sm)
    assert (bad["status"], bad.get("error"), bad.get("cause")) == ("FAILED", _ITEM_ERROR, _ITEM_CAUSE), (
        f"a catcher naming {_THRESHOLD} must not catch the iteration's {_ITEM_ERROR}; the "
        f"execution ended {(bad['status'], bad.get('error'), bad.get('cause'))!r}"
    )
    entered = [e["stateEnteredEventDetails"]["name"] for e in events if e["type"] == "PassStateEntered"]
    assert "Salvaged" not in entered, f"the unmatched catcher still routed to Salvaged: {entered!r}"
    salvaged = [e["stateEnteredEventDetails"]["name"] for e in ok_events if e["type"] == "PassStateEntered"]
    assert "Salvaged" in salvaged, f"the control never reached Salvaged: {salvaged!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
