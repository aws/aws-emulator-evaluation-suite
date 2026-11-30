"""jsonata-round-rounds-half-to-even-at-requested-precision."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-round-rounds-half-to-even-at-requested-precision"
GROUP = "jsonata"
SERVICES = ["stepfunctions"]

_DEFINITION = {
    "QueryLanguage": "JSONata",
    "StartAt": "Rounder",
    "States": {
        "Rounder": {
            "Type": "Pass",
            "Output": {
                "twoPlaces": "{% $round($states.input.price, 2) %}",
                "tens": "{% $round($states.input.count, -1) %}",
                "oddHalf": "{% $round($states.input.oddHalf) %}",
                "evenHalf": "{% $round($states.input.evenHalf) %}",
                "below": "{% $round($states.input.below) %}",
            },
            "End": True,
        }
    },
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_s(ctx, cap: float) -> float:
    """A wait bounded by the check's remaining budget, never below a small floor."""
    left = ctx.time_left()
    return cap if left is None else max(5.0, min(cap, left - 30.0))


def _role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-sfn-round-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "states.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Description="sim2real role for a Pass-only workflow",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _delete_machine(ctx, sfn, arn: str) -> None:
    """Delete the state machine and poll until it is deleting or gone, before its role goes.

    Every execution has ended by then, so nothing the deleting machine still holds uses the role.
    """
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + _wait_s(ctx, 30.0)
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if status == "DELETING":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine still {status!r} after its delete")
        time.sleep(2)


def _machine(ctx, sfn, role_arn: str) -> str:
    name = ctx.unique_name("sim2real-sfn-round-")
    # A new role can take a few seconds before Step Functions accepts it.
    for attempt in range(8):
        try:
            arn = sfn.create_state_machine(
                name=name,
                definition=json.dumps(_DEFINITION),
                roleArn=role_arn,
                type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: _delete_machine(ctx, sfn, arn), "StateMachineDoesNotExist"))
    return arn


def _execute(ctx, sfn, sm_arn: str, payload: dict) -> dict:
    exec_arn = sfn.start_execution(
        stateMachineArn=sm_arn,
        name=ctx.unique_name("sim2real-run-"),
        input=json.dumps(payload),
    )["executionArn"]
    ctx.on_cleanup(
        _teardown(
            lambda: sfn.stop_execution(executionArn=exec_arn), "ExecutionDoesNotExist"
        )
    )
    deadline = time.monotonic() + _wait_s(ctx, 60.0)
    while True:
        desc = sfn.describe_execution(executionArn=exec_arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING at its deadline: {desc['status']!r}")
        time.sleep(1)


def _history(sfn, exec_arn: str) -> list:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=exec_arn)
    return [e for page in pages for e in page["events"]]


@tags(
    "axis:happy-path",
    "cap:c7",
    "concern:data-plane",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """JSONata `$round` in a Step Functions state rounds to the requested decimal place, negative
    places included, and breaks an exact half toward the even digit (11.5 to 12, 12.5 to 12).

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    Reference: https://docs.jsonata.org/numeric-functions
    """
    sfn = ctx.client("stepfunctions")
    sm_arn = _machine(ctx, sfn, _role(ctx))

    payload = {"price": 123.456, "count": 125, "oddHalf": 11.5, "evenHalf": 12.5, "below": 7.3}
    desc = _execute(ctx, sfn, sm_arn, payload)
    assert desc["status"] == "SUCCEEDED", (
        f"the rounding execution ended {desc['status']!r}: "
        f"error={desc.get('error')!r} cause={desc.get('cause')!r}"
    )
    got = json.loads(desc["output"])
    expected = {"twoPlaces": 123.46, "tens": 120, "oddHalf": 12, "evenHalf": 12, "below": 7}
    assert got == expected, f"$round produced {got!r}, expected {expected!r}"

    events = _history(sfn, desc["executionArn"])
    exited = [e for e in events if e["type"] == "PassStateExited"]
    assert len(exited) == 1, f"expected one PassStateExited event, got {len(exited)}"
    details = exited[0]["stateExitedEventDetails"]
    assert details["name"] == "Rounder", f"the exited state was {details['name']!r}"
    assert json.loads(details["output"]) == expected, (
        f"the state's recorded output {details['output']!r} differs from {expected!r}"
    )
    assert events[-1]["type"] == "ExecutionSucceeded", (
        f"the history ends with {events[-1]['type']!r}, not ExecutionSucceeded"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
