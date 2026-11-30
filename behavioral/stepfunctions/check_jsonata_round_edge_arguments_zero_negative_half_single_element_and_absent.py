"""jsonata-round-edge-arguments-zero-negative-half-single-element-and-absent."""

from __future__ import annotations

import json
import time
from decimal import Decimal

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-round-edge-arguments-zero-negative-half-single-element-and-absent"
GROUP = "jsonata"
SERVICES = ["stepfunctions"]

_DEFINITION = {
    "QueryLanguage": "JSONata",
    "StartAt": "Edges",
    "States": {
        "Edges": {
            "Type": "Pass",
            "Output": {
                "zero": "{% $round($states.input.zero) %}",
                "negativeHalf": "{% $round($states.input.negativeHalf) %}",
                "tinyToZero": "{% $round($states.input.tiny, 2) %}",
                "singleton": "{% $round($states.input.singleton) %}",
                "decimalHalf": "{% $round($states.input.decimalHalf, 1) %}",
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
    name = ctx.unique_name("sim2real-sfn-redge-")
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
    name = ctx.unique_name("sim2real-sfn-redge-")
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
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """JSONata `$round` keeps zero and breaks -2.5 and 1.25 (at one place) toward the even digit;
    a one-element array, unlike its bare number, and an absent argument each fail the state.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    Reference: https://docs.jsonata.org/numeric-functions
    """
    sfn = ctx.client("stepfunctions")
    sm_arn = _machine(ctx, sfn, _role(ctx))

    edges = {"zero": 0, "negativeHalf": -2.5, "tiny": 0.004, "singleton": 3.5, "decimalHalf": 1.25}
    desc = _execute(ctx, sfn, sm_arn, edges)
    assert desc["status"] == "SUCCEEDED", (
        f"the edge execution ended {desc['status']!r}: "
        f"error={desc.get('error')!r} cause={desc.get('cause')!r}"
    )
    # Decimal parsing grades the half-even tie-break on 1.25 by its digits, not by float equality.
    got = json.loads(desc["output"], parse_float=Decimal)
    expected = {
        "zero": 0,
        "negativeHalf": -2,
        "tinyToZero": 0,
        "singleton": 4,
        "decimalHalf": Decimal("1.2"),
    }
    assert got == expected, f"$round produced {got!r}, expected {expected!r}"

    prefix = (
        "An error occurred while executing the state 'Edges' (entered at the event id #2). "
    )
    refusals = [
        (
            dict(edges, singleton=[3.5]),
            prefix + "The JSONata expression '$round($states.input.singleton)' specified for the "
            "field 'Output/singleton' threw an error during evaluation. T0410: Argument 1 of "
            'function "round" does not match function signature',
        ),
        (
            {k: v for k, v in edges.items() if k != "zero"},
            prefix + "The JSONata expression '$round($states.input.zero)' specified for the "
            "field 'Output/zero' returned nothing (undefined).",
        ),
    ]
    for payload, cause in refusals:
        failed = _execute(ctx, sfn, sm_arn, payload)
        got_failure = (failed["status"], failed.get("error"), failed.get("cause"))
        assert got_failure == ("FAILED", "States.QueryEvaluationError", cause), (
            f"input {payload!r} gave {got_failure!r}"
        )
        assert "output" not in failed, (
            f"the failed execution still has output {failed.get('output')!r}"
        )
        events = _history(sfn, failed["executionArn"])
        types = [e["type"] for e in events]
        assert "PassStateExited" not in types, f"the failed state still exited: {types!r}"
        evaluation = [e for e in events if e["type"] == "EvaluationFailed"]
        assert len(evaluation) == 1, f"expected one EvaluationFailed event, got {types!r}"
        detail = evaluation[0]["evaluationFailedEventDetails"]
        assert (detail["state"], detail.get("error")) == ("Edges", "States.QueryEvaluationError"), (
            f"the EvaluationFailed event named {detail!r}"
        )
        assert types[-1] == "ExecutionFailed", f"the history ends with {types[-1]!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
