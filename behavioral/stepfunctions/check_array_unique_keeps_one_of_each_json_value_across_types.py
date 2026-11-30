"""array-unique-keeps-one-of-each-json-value-across-types."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "array-unique-keeps-one-of-each-json-value-across-types"
GROUP = "intrinsic_functions"
SERVICES = ["stepfunctions"]

_ASSUME = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}

# Duplicates of every JSON kind, with a number and its string form kept apart.
_MIXED = [7, "7", 7, True, None, "seven", {"k": 7}, None, [7], True, {"k": 7}, [7], "seven", "7"]

_DEFINITION = {
    "StartAt": "Dedupe",
    "States": {
        "Dedupe": {
            "Type": "Pass",
            "Parameters": {"distinct.$": "States.ArrayUnique($.values)"},
            "Next": "Measure",
        },
        "Measure": {
            "Type": "Pass",
            "Parameters": {
                "distinct.$": "$.distinct",
                "size.$": "States.ArrayLength($.distinct)",
            },
            "End": True,
        },
    },
}


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _canon(value) -> str:
    return json.dumps(value, sort_keys=True)


def _gone(fn, *codes: str):
    def undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise
    return undo


def _machine(ctx, sfn, role_arn: str) -> str:
    """Create the STANDARD machine, retrying only while the new role's trust propagates."""
    name = ctx.unique_name("sim2real-uniq-mixed-")
    last = None
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(_DEFINITION), roleArn=role_arn,
                type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException":
                raise
            last = exc
            time.sleep(min(2.0 * 2 ** attempt, 12.0))
            continue
        ctx.on_cleanup(_gone(lambda: sfn.delete_state_machine(stateMachineArn=arn),
                             "StateMachineDoesNotExist"))
        return arn
    raise AssertionError(f"CreateStateMachine never accepted the new role: {last!r}")


def _finish(ctx, sfn, exec_arn: str) -> dict:
    deadline = time.monotonic() + max(20.0, min(120.0, _time_left(ctx) - 30.0))
    while True:
        desc = sfn.describe_execution(executionArn=exec_arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING at the deadline: {desc['status']!r}")
        time.sleep(1.0)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """States.ArrayUnique keeps exactly one copy of each distinct JSON value, comparing by value
    across numbers, strings, booleans, null, objects and arrays, so 7 and "7" both survive.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/intrinsic-functions.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")

    role = ctx.unique_name("sim2real-uniq-mixed-role-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_ASSUME),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    sm_arn = _machine(ctx, sfn, role_arn)
    exec_arn = sfn.start_execution(
        stateMachineArn=sm_arn, name=ctx.unique_name("mixed-"),
        input=json.dumps({"values": _MIXED}),
    )["executionArn"]
    desc = _finish(ctx, sfn, exec_arn)
    assert desc["status"] == "SUCCEEDED", (
        f"ArrayUnique over mixed values must succeed, got {desc['status']!r} "
        f"error={desc.get('error')!r} cause={desc.get('cause')!r}"
    )
    out = json.loads(desc["output"])
    distinct = out["distinct"]

    want = sorted({_canon(v) for v in _MIXED})
    got = sorted(_canon(v) for v in distinct)
    assert got == want, f"ArrayUnique must keep each distinct value once: want {want!r}, got {got!r}"
    assert out["size"] == len(want), (
        f"ArrayLength of the deduplicated array must be {len(want)}, got {out['size']!r}"
    )

    # The state's own exit event carries the same array the execution returned.
    exits = []
    for page in sfn.get_paginator("get_execution_history").paginate(executionArn=exec_arn):
        exits.extend(
            e["stateExitedEventDetails"] for e in page["events"]
            if e["type"] == "PassStateExited" and e["stateExitedEventDetails"]["name"] == "Dedupe"
        )
    assert len(exits) == 1, f"expected one PassStateExited for Dedupe, got {len(exits)}"
    dedupe_out = json.loads(exits[0]["output"])["distinct"]
    assert sorted(_canon(v) for v in dedupe_out) == want, (
        f"the Dedupe state's recorded output differs from the distinct set: {dedupe_out!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
