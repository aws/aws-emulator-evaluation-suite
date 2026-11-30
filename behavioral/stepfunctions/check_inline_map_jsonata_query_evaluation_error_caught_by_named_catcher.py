"""inline-map-jsonata-query-evaluation-error-caught-by-named-catcher."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "inline-map-jsonata-query-evaluation-error-caught-by-named-catcher"
GROUP = "jsonata"
SERVICES = ["stepfunctions"]

_ERROR = "States.QueryEvaluationError"
# A deleted state machine reads DELETING for a while before it is gone.
_DELETE_WAIT_S = 360.0

_DEFINITION = {
    "QueryLanguage": "JSONata",
    "StartAt": "Scale",
    "States": {
        "Scale": {
            "Type": "Map",
            "Items": "{% $states.input.readings %}",
            "MaxConcurrency": 1,
            "ItemProcessor": {
                "ProcessorConfig": {"Mode": "INLINE"},
                "StartAt": "Double",
                "States": {"Double": {"Type": "Pass", "Output": "{% $states.input * 2 %}", "End": True}},
            },
            "Output": "{% {'scaled': $states.result} %}",
            "Catch": [
                {"ErrorEquals": ["States.Timeout"], "Next": "Unexpected"},
                {
                    "ErrorEquals": [_ERROR],
                    "Output": "{% {'caught': $states.errorOutput.Error, "
                              "'causeType': $type($states.errorOutput.Cause)} %}",
                    "Next": "Recovered",
                },
            ],
            "Next": "Done",
        },
        "Done": {"Type": "Succeed"},
        "Recovered": {"Type": "Succeed"},
        "Unexpected": {"Type": "Fail", "Error": "WrongCatcher"},
    },
}


def _left(ctx, reserve_s: float, floor_s: float) -> float:
    """Wait allowance from the runner's remaining time, kept at or above ``floor_s``."""
    left = ctx.time_left()
    left = 240.0 if left is None else left
    return max(floor_s, left - reserve_s)


def _safe(fn, *missing: str):
    """Teardown that ignores only the resource's own not-found codes."""

    def go() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return go


def _remove_machine(ctx, sfn, arn: str) -> None:
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + min(_DELETE_WAIT_S, _left(ctx, 5.0, 10.0))
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("state machine was still present after deletion")
        time.sleep(2)


def _stop_running(sfn, arn: str) -> None:
    if sfn.describe_execution(executionArn=arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=arn)


def _execute(ctx, sfn, sm_arn: str, readings: list) -> tuple:
    arn = sfn.start_execution(stateMachineArn=sm_arn,
                              input=json.dumps({"readings": readings}))["executionArn"]
    ctx.on_cleanup(_safe(lambda a=arn: _stop_running(sfn, a), "ExecutionDoesNotExist"))
    deadline = time.monotonic() + _left(ctx, 30.0, 15.0)
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] != "RUNNING":
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"execution over {readings!r} never finished")
        time.sleep(1)
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=arn)
    return desc, [event for page in pages for event in page["events"]]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A JSONata expression that fails inside an inline Map iteration raises
    States.QueryEvaluationError, which the Map's catcher naming it catches.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")

    role_name = ctx.unique_name("sim2real-qerr-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_safe(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    for attempt in range(10):
        try:
            sm_arn = sfn.create_state_machine(
                name=ctx.unique_name("sim2real-qerr-sm-"), definition=json.dumps(_DEFINITION),
                roleArn=role_arn, tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # Until IAM propagates the new role, Step Functions refuses to assume it.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_safe(lambda: _remove_machine(ctx, sfn, sm_arn), "StateMachineDoesNotExist"))

    # The legal neighbour: numbers only, every iteration evaluates and the Map takes Next.
    ok, _ = _execute(ctx, sfn, sm_arn, [1, 2, 3])
    assert ok["status"] == "SUCCEEDED", f"numeric readings ended {ok['status']!r} ({ok.get('error')!r})"
    assert json.loads(ok["output"]) == {"scaled": [2, 4, 6]}, (
        f"numeric readings produced {ok.get('output')!r}, expected each doubled"
    )

    bad, events = _execute(ctx, sfn, sm_arn, [1, "two", 3])
    assert bad["status"] == "SUCCEEDED", (
        f"a caught {_ERROR} must let the execution succeed; it ended {bad['status']!r} "
        f"with {bad.get('error')!r}"
    )
    assert json.loads(bad["output"]) == {"caught": _ERROR, "causeType": "string"}, (
        f"the named catcher must receive Error {_ERROR!r} and a string Cause; got {bad.get('output')!r}"
    )
    failed = [e["mapIterationFailedEventDetails"]["index"] for e in events
              if e["type"] == "MapIterationFailed"]
    assert failed == [1], f"expected only the iteration over the string item (index 1) to fail: {failed!r}"
    finished = [e["stateEnteredEventDetails"]["name"] for e in events
                if e["type"] == "SucceedStateEntered"]
    assert finished == ["Recovered"], f"the execution ended through {finished!r}, not Recovered"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
