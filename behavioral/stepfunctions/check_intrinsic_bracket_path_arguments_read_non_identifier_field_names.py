"""intrinsic-bracket-path-arguments-read-non-identifier-field-names."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "intrinsic-bracket-path-arguments-read-non-identifier-field-names"
GROUP = "intrinsics"
SERVICES = ["stepfunctions"]

# Each argument names a field whose key holds a space or a hyphen, so it must use bracket notation.
_PARAMS = {
    "label.$": "States.Format('{}/{}', $['order id'], $.meta['region-code'])",
    "lines.$": "States.ArrayLength($['line items'])",
    "next.$": "States.MathAdd($['unit-price'], 1)",
    "nested.$": "States.Format('<{}>', $.abc.['def ghi'])",
}


def _window(ctx, ceiling: float) -> float:
    """A wait bound inside the runner's remaining time, never below 10 s."""
    left = ctx.time_left()
    return ceiling if left is None else max(10.0, min(ceiling, left - 20.0))


def _describable(sfn, arn: str) -> bool:
    try:
        sfn.describe_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
            return False
        raise
    return True


def _delete_machine(ctx, sfn, arn: str) -> None:
    """Delete the machine and poll DescribeStateMachine until it is gone."""
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
            raise
    deadline = time.monotonic() + _window(ctx, 240.0)
    while _describable(sfn, arn):
        if time.monotonic() > deadline:
            raise AssertionError("bracket-path machine still describes after its delete")
        time.sleep(2)


def _delete_role(iam, sfn, role: str, machines: list) -> None:
    """Remove the role only after every machine that was created with it is gone."""
    users = [m for m in machines if _describable(sfn, m)]
    if users:
        raise AssertionError(f"role left in place: {len(users)} machine(s) still use it")
    try:
        iam.delete_role(RoleName=role)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _machine(ctx, sfn) -> str:
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-sfn-brkt-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "states.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    machines: list = []
    ctx.on_cleanup(lambda: _delete_role(iam, sfn, role, machines))

    definition = {
        "StartAt": "Read",
        "States": {"Read": {"Type": "Pass", "Parameters": _PARAMS, "End": True}},
    }
    name = ctx.unique_name("sim2real-sfn-brkt-")
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, roleArn=role_arn, definition=json.dumps(definition), type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # A new role becomes assumable by the service only once IAM has propagated it.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 16))
    machines.append(arn)
    ctx.on_cleanup(lambda a=arn: _delete_machine(ctx, sfn, a))
    return arn


def _complete(ctx, sfn, arn: str, payload: dict) -> dict:
    """Start an execution and describe it until it is no longer RUNNING."""
    ex = sfn.start_execution(stateMachineArn=arn, input=json.dumps(payload))["executionArn"]
    deadline = time.monotonic() + _window(ctx, 90.0)
    while True:
        desc = sfn.describe_execution(executionArn=ex)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution for {payload!r} still RUNNING at its deadline")
        time.sleep(1)


def _exit_output(sfn, execution_arn: str) -> dict:
    """The output the history records when the Pass state exits."""
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=execution_arn)
    exits = [e for page in pages for e in page["events"] if e["type"] == "PassStateExited"]
    assert len(exits) == 1, f"expected one PassStateExited event, got {len(exits)}"
    return json.loads(exits[0]["stateExitedEventDetails"]["output"])


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Intrinsic arguments written in bracket notation resolve field names holding spaces or hyphens,
    at the top level and nested, and each function computes on the value it reaches.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/intrinsic-functions.html
    """
    sfn = ctx.client("stepfunctions")
    arn = _machine(ctx, sfn)
    cases = [
        (
            {"order id": "A-17", "meta": {"region-code": "west"}, "line items": [1, 2, 3],
             "unit-price": 41, "abc": {"def ghi": "inner"}},
            {"label": "A-17/west", "lines": 3, "next": 42, "nested": "<inner>"},
        ),
        (
            {"order id": "B 9", "meta": {"region-code": "ést"}, "line items": [],
             "unit-price": -1, "abc": {"def ghi": "x y"}},
            {"label": "B 9/ést", "lines": 0, "next": 0, "nested": "<x y>"},
        ),
    ]
    for payload, expected in cases:
        desc = _complete(ctx, sfn, arn, payload)
        assert desc["status"] == "SUCCEEDED", (
            f"bracket-path run ended {desc['status']!r} error={desc.get('error')!r} "
            f"cause={desc.get('cause')!r}"
        )
        got = json.loads(desc["output"])
        assert got == expected, f"for input {payload!r} expected {expected!r}, got {got!r}"
        recorded = _exit_output(sfn, desc["executionArn"])
        assert recorded == got, (
            f"history exit output {recorded!r} differs from execution output {got!r}"
        )
    # The delete outlasts the teardown budget, so it is awaited while the role still exists.
    _delete_machine(ctx, sfn, arn)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
