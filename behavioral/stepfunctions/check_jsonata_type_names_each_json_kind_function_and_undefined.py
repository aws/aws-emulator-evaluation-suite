"""jsonata-type-names-each-json-kind-function-and-undefined."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-type-names-each-json-kind-function-and-undefined"
GROUP = "jsonata"
SERVICES = ["stepfunctions"]

_STATES_TRUST = json.dumps(
    {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "states.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
)

# Field name -> (input value, $type answer AWS documents for it).
_KINDS = {
    "nul": (None, "null"),
    "zero": (0, "number"),
    "negFraction": (-1.5, "number"),
    "blank": ("", "string"),
    "wide": ("中😀é", "string"),
    "digitText": ("42", "string"),
    "yes": (True, "boolean"),
    "no": (False, "boolean"),
    "noItems": ([], "array"),
    "oneItem": ([1], "array"),
    "noKeys": ({}, "object"),
}


def _teardown(undo, *not_found: str):
    """``undo()`` as a cleanup; a code outside ``not_found`` propagates."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _bound(ctx, cap_s: float, floor_s: float = 15.0) -> float:
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(floor_s, min(cap_s, left - 20.0))


def _remove_machine(ctx, sfn, arn: str) -> None:
    """Delete, then poll until the state machine is not found."""
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
            raise
    deadline = time.monotonic() + _bound(ctx, 240.0, 5.0)
    while True:
        try:
            now = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine not gone after delete; status {now!r}")
        time.sleep(1)


def _provision(ctx, sfn, definition: dict) -> str:
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-typerole-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=_STATES_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    name = ctx.unique_name("sim2real-type-")
    # The new role may not be assumable yet; IAM offers nothing to poll, so the create retries.
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name,
                definition=json.dumps(definition),
                roleArn=role_arn,
                type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(lambda a=arn: _remove_machine(ctx, sfn, a))
    return arn


def _execute(ctx, sfn, arn: str, data: dict) -> dict:
    exe = sfn.start_execution(
        stateMachineArn=arn, name=ctx.unique_name("type-"), input=json.dumps(data)
    )["executionArn"]
    ctx.on_cleanup(
        _teardown(lambda e=exe: sfn.stop_execution(executionArn=e), "ExecutionDoesNotExist")
    )
    deadline = time.monotonic() + _bound(ctx, 120.0)
    while True:
        desc = sfn.describe_execution(executionArn=exe)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError("the $type execution stayed RUNNING past its deadline")
        time.sleep(1)


@tags("axis:happy-path", "cap:c3", "cap:c7", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """JSONata $type names null, number, string, boolean, array and object for every JSON value
    including the empty and zero ones, 'function' for a built-in or lambda, and the string
    'undefined' for an absent value.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    sfn = ctx.client("stepfunctions")
    output = {k: f"{{% $type($states.input.{k}) %}}" for k in _KINDS}
    output["builtin"] = "{% $type($sum) %}"
    output["lambda"] = "{% $type(function($v){ $v }) %}"
    output["literalNull"] = "{% $type(null) %}"
    output["absent"] = "{% $exists($type($states.input.nowhere)) %}"
    output["absentRaw"] = "{% $type($states.input.nowhere) %}"
    definition = {
        "QueryLanguage": "JSONata",
        "StartAt": "Classify",
        "States": {"Classify": {"Type": "Pass", "Output": output, "End": True}},
    }
    machine = _provision(ctx, sfn, definition)

    desc = _execute(ctx, sfn, machine, {k: v for k, (v, _) in _KINDS.items()})
    assert desc["status"] == "SUCCEEDED", (
        f"$type execution was {desc['status']!r}: {desc.get('error')!r} {desc.get('cause')!r}"
    )
    seen = json.loads(desc["output"])
    want = {k: t for k, (_, t) in _KINDS.items()}
    want.update(builtin="function", literalNull="null", absent=True, absentRaw="undefined")
    want["lambda"] = "function"
    assert seen == want, f"$type answered {seen!r}, expected {want!r}"
    assert seen["absent"] is True, f"$exists over $type of an absent value gave {seen['absent']!r}"

    # Swapping each field's value for another kind changes every answer, so none is fixed.
    rotated = {"nul": "x", "zero": [], "blank": {}, "yes": None, "noItems": 3, "noKeys": True}
    data = {k: v for k, (v, _) in _KINDS.items()}
    data.update(rotated)
    desc2 = _execute(ctx, sfn, machine, data)
    assert desc2["status"] == "SUCCEEDED", f"second $type execution was {desc2['status']!r}"
    seen2 = json.loads(desc2["output"])
    got = {k: seen2.get(k) for k in rotated}
    expect = {
        "nul": "string",
        "zero": "array",
        "blank": "object",
        "yes": "null",
        "noItems": "number",
        "noKeys": "boolean",
    }
    assert got == expect, f"$type of the swapped values was {got!r}, expected {expect!r}"

    # Removed in the body so the role outlives the state machine that uses it.
    _remove_machine(ctx, sfn, machine)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
