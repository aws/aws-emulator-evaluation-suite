"""jsonata-count-returns-length-and-counts-a-scalar-as-one."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-count-returns-length-and-counts-a-scalar-as-one"
GROUP = "jsonata"
SERVICES = ["stepfunctions"]

_ASSUME_BY_STATES = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "states.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}

_DEFINITION = {
    "QueryLanguage": "JSONata",
    "StartAt": "Tally",
    "States": {
        "Tally": {
            "Type": "Pass",
            "Output": {
                "items": "{% $count($states.input.items) %}",
                "empty": "{% $count($states.input.empty) %}",
                "label": "{% $count($states.input.label) %}",
                "meta": "{% $count($states.input.meta) %}",
                "absent": "{% $count($states.input.nothingHere) %}",
            },
            "Next": "Route",
        },
        "Route": {
            "Type": "Choice",
            "Choices": [{"Condition": "{% $states.input.items = 4 %}", "Next": "FourItems"}],
            "Default": "OtherCount",
        },
        "FourItems": {"Type": "Succeed"},
        "OtherCount": {"Type": "Fail", "Error": "UnexpectedCount", "Cause": "count was not 4"},
    },
}

_INPUT = {
    "items": [10, 20, 30, 40],
    "empty": [],
    "label": "solo",
    "meta": {"a": 1, "b": 2},
}


def _undo_unless_gone(undo, *gone_codes):
    """Cleanup that calls ``undo``; only the listed not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _execution_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-sfn-count-")
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(_ASSUME_BY_STATES),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_undo_unless_gone(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _state_machine(ctx, role_arn: str) -> str:
    """Create the machine; a new role can take seconds before Step Functions may assume it."""
    sfn = ctx.client("stepfunctions")
    name = ctx.unique_name("sim2real-sfn-count-")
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
    ctx.on_cleanup(
        _undo_unless_gone(
            lambda: sfn.delete_state_machine(stateMachineArn=arn), "StateMachineDoesNotExist"
        )
    )
    return arn


def _run_to_end(ctx, sm_arn: str, payload: dict) -> dict:
    sfn = ctx.client("stepfunctions")
    exec_arn = sfn.start_execution(
        stateMachineArn=sm_arn, name=ctx.unique_name("run-"), input=json.dumps(payload)
    )["executionArn"]
    left = ctx.time_left() or 120.0
    deadline = time.monotonic() + max(15.0, min(90.0, left - 30.0))
    while True:
        desc = sfn.describe_execution(executionArn=exec_arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING at its deadline: {desc['status']!r}")
        time.sleep(1)


def _history(ctx, exec_arn: str) -> list:
    pages = ctx.client("stepfunctions").get_paginator("get_execution_history").paginate(
        executionArn=exec_arn
    )
    return [event for page in pages for event in page["events"]]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """JSONata $count returns an array's length, 0 for an empty array or an absent value, and 1 for
    a string or an object, which it counts as a one-item array; a Choice routes on the count.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    sm_arn = _state_machine(ctx, _execution_role(ctx))
    desc = _run_to_end(ctx, sm_arn, _INPUT)
    assert desc["status"] == "SUCCEEDED", (
        f"status {desc['status']!r}, error {desc.get('error')!r}, cause {desc.get('cause')!r}"
    )
    out = json.loads(desc["output"])
    expected = {"items": len(_INPUT["items"]), "empty": 0, "label": 1, "meta": 1, "absent": 0}
    assert out == expected, f"$count results {out!r}, expected {expected!r}"
    assert all(type(v) is int for v in out.values()), f"counts are not JSON integers: {out!r}"

    events = _history(ctx, desc["executionArn"])
    entered = [
        e["stateEnteredEventDetails"]["name"] for e in events if "stateEnteredEventDetails" in e
    ]
    assert entered == ["Tally", "Route", "FourItems"], (
        f"states entered {entered!r}; the Choice on a count of 4 must reach FourItems"
    )
    assert not any(e["type"] == "FailStateEntered" for e in events), "the Fail state was entered"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
