"""jsonata-distinct-keeps-first-occurrences-by-deep-equality."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-distinct-keeps-first-occurrences-by-deep-equality"
GROUP = "jsonata"
SERVICES = ["stepfunctions"]

_ASSUME_BY_STATES = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}
_STATE = "Dedupe"


def _ignoring_gone(undo, *gone_codes):
    """A cleanup that re-raises every failure except the resource's own not-found codes."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _bounded(ctx, ceiling_s: float, floor_s: float = 15.0) -> float:
    """Seconds a wait may take: what the runner leaves, capped, never under the floor."""
    left = ctx.time_left()
    if left is None:
        return ceiling_s
    return max(floor_s, min(ceiling_s, left - 20.0))


def _typed(value):
    """The value with each scalar paired with its JSON type: true never equals 1, nor 3.0 equals 3."""
    if isinstance(value, list):
        return ["array", [_typed(item) for item in value]]
    if isinstance(value, dict):
        return ["object", {key: _typed(item) for key, item in value.items()}]
    return [type(value).__name__, value]


def _remove_machine(ctx, sfn, arn: str) -> None:
    """Delete the machine and wait until it reads as gone or DELETING, so its role outlives it."""
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
            return
        raise
    deadline = time.monotonic() + _bounded(ctx, 50.0, 10.0)
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        # Its executions are terminal, so a machine marked DELETING no longer uses its role.
        if status == "DELETING":
            return
        if time.monotonic() > deadline:
            raise AssertionError("state machine still readable after its delete")
        time.sleep(2)


def _machine(ctx, sfn, iam, states: dict) -> str:
    """A STANDARD JSONata machine under a role of its own with no permissions."""
    role = ctx.unique_name("sim2real-sfn-dedupe-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_ASSUME_BY_STATES),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_ignoring_gone(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    definition = json.dumps({"QueryLanguage": "JSONata", "StartAt": _STATE, "States": states})
    for attempt in range(8):
        try:
            arn = sfn.create_state_machine(
                name=ctx.unique_name("sim2real-sfn-dedupe-"), definition=definition,
                roleArn=role_arn, type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            # A new role cannot be assumed by Step Functions until IAM has propagated it.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 8))
            continue
        ctx.on_cleanup(lambda a=arn: _remove_machine(ctx, sfn, a))
        return arn
    raise AssertionError("create_state_machine never accepted the new role")


def _finish(ctx, sfn, machine_arn: str, payload: dict) -> tuple[dict, list]:
    """Start one execution, poll it to a terminal status and return it with its history."""
    exec_arn = sfn.start_execution(
        stateMachineArn=machine_arn, name=ctx.unique_name("dedupe-"), input=json.dumps(payload),
    )["executionArn"]
    deadline = time.monotonic() + _bounded(ctx, 120.0)
    while True:
        desc = sfn.describe_execution(executionArn=exec_arn)
        if desc["status"] != "RUNNING":
            break
        if time.monotonic() > deadline:
            raise AssertionError("execution of a single Pass state never left RUNNING")
        time.sleep(1)
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=exec_arn)
    return desc, [event for page in pages for event in page["events"]]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """JSONata $distinct keeps the first occurrence of each value in input order, compares objects
    and arrays by deep equality and numbers by value, keeps 1 apart from "1", and returns a scalar.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")
    red, green, blue = (ctx.unique_name(p) for p in ("red-", "green-", "blue-"))

    output = {
        "labels": "{% $distinct($states.input.labels) %}",
        "records": "{% $distinct($states.input.records) %}",
        "pairs": "{% $distinct([[1, 2], [1, 2], [2, 1]]) %}",
        "kinds": "{% $distinct([1, '1', 1, true, true, null, null, false]) %}",
        "numbers": "{% $distinct([1, 1.0, 2.50, 2.5, 3]) %}",
        "lone": "{% $distinct($states.input.lone) %}",
    }
    machine = _machine(ctx, sfn, iam, {_STATE: {"Type": "Pass", "Output": output, "End": True}})
    payload = {
        "labels": [green, red, green, blue, red, blue],
        "records": [
            {"id": red, "qty": 1},
            {"qty": 1, "id": red},
            {"id": red, "qty": 2},
            {"id": blue, "qty": 1},
        ],
        "lone": blue,
    }
    desc, events = _finish(ctx, sfn, machine, payload)
    assert desc["status"] == "SUCCEEDED", (
        f"execution ended {desc['status']!r}: error={desc.get('error')!r} cause={desc.get('cause')!r}"
    )
    got = json.loads(desc["output"])
    want = {
        "labels": [green, red, blue],
        "records": [{"id": red, "qty": 1}, {"id": red, "qty": 2}, {"id": blue, "qty": 1}],
        "pairs": [[1, 2], [2, 1]],
        "kinds": [1, "1", True, None, False],
        "numbers": [1, 2.5, 3],
        "lone": blue,
    }
    for key, expected in want.items():
        assert _typed(got.get(key)) == _typed(expected), (
            f"{output[key]} gave {json.dumps(got.get(key))}, expected {json.dumps(expected)}"
        )

    exited = [e for e in events if e["type"] == "PassStateExited"]
    assert len(exited) == 1, f"history holds {len(exited)} PassStateExited events, expected 1"
    details = exited[0]["stateExitedEventDetails"]
    assert details["name"] == _STATE, f"the exited state is {details['name']!r}, expected {_STATE!r}"
    assert json.loads(details["output"]) == got, (
        f"the history's state output {details['output']!r} differs from the execution output"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
