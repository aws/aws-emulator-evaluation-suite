"""array-get-item-one-element-unicode-and-empty-array-edges."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "array-get-item-one-element-unicode-and-empty-array-edges"
GROUP = "intrinsic_functions"
SERVICES = ["stepfunctions"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}

_EMPTY_CALL = "States.ArrayGetItem($.nothing, 0)"
_DEFINITION = {
    "StartAt": "Route",
    "States": {
        "Route": {
            "Type": "Choice",
            "Choices": [{"Variable": "$.empty", "BooleanEquals": True, "Next": "FromEmpty"}],
            "Default": "Pick",
        },
        "Pick": {
            "Type": "Pass",
            "Parameters": {
                "only.$": "States.ArrayGetItem($.single, 0)",
                "glyph.$": "States.ArrayGetItem($.scripts, $.last)",
                "first.$": "States.ArrayGetItem($.scripts, 0)",
                "inner.$": "States.ArrayGetItem($.nested, 0)",
            },
            "End": True,
        },
        "FromEmpty": {"Type": "Pass", "Parameters": {"none.$": _EMPTY_CALL}, "End": True},
    },
}

_SCRIPTS = ["été", "日本語", "مرحبا", "\U0001f642\U0001f30a"]


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _swallow_missing(fn, *codes: str):
    def undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise
    return undo


def _make_machine(ctx, sfn, role_arn: str) -> str:
    """A STANDARD machine on the check's role, retried only while that role's trust propagates."""
    name = ctx.unique_name("sim2real-getitem-edge-")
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
        ctx.on_cleanup(_swallow_missing(lambda: sfn.delete_state_machine(stateMachineArn=arn),
                                        "StateMachineDoesNotExist"))
        return arn
    raise AssertionError(f"CreateStateMachine never accepted the new role: {last!r}")


def _settle(ctx, sfn, sm_arn: str, payload: dict) -> tuple[str, dict]:
    exec_arn = sfn.start_execution(
        stateMachineArn=sm_arn, name=ctx.unique_name("edge-"), input=json.dumps(payload),
    )["executionArn"]
    deadline = time.monotonic() + max(20.0, min(120.0, _time_left(ctx) - 30.0))
    while True:
        desc = sfn.describe_execution(executionArn=exec_arn)
        if desc["status"] != "RUNNING":
            return exec_arn, desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution did not finish before the deadline: {desc['status']!r}")
        time.sleep(1.0)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """States.ArrayGetItem returns the sole element of a one-element array, multi-byte strings
    unchanged at index 0 and at a path index, and a nested array whole; index 0 of [] fails.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/intrinsic-functions.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")

    role = ctx.unique_name("sim2real-getitem-edge-role-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_swallow_missing(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    sm_arn = _make_machine(ctx, sfn, role_arn)

    single = {"sku": "ü-1", "qty": 3}
    nested = [["α", "β"], ["γ"]]
    _, ok = _settle(ctx, sfn, sm_arn, {
        "empty": False, "single": [single], "scripts": _SCRIPTS,
        "last": len(_SCRIPTS) - 1, "nested": nested,
    })
    assert ok["status"] == "SUCCEEDED", (
        f"the in-range lookups must succeed, got {ok['status']!r} cause={ok.get('cause')!r}"
    )
    out = json.loads(ok["output"])
    assert out["only"] == single, f"index 0 of a one-element array must be {single!r}, got {out['only']!r}"
    assert out["glyph"] == _SCRIPTS[-1], (
        f"the last multi-byte element must come back unchanged as {_SCRIPTS[-1]!r}, got {out['glyph']!r}"
    )
    assert out["first"] == _SCRIPTS[0], (
        f"index 0 must return {_SCRIPTS[0]!r} unchanged, got {out['first']!r}"
    )
    assert out["inner"] == nested[0], (
        f"an element that is itself an array must come back whole as {nested[0]!r}, got {out['inner']!r}"
    )

    empty_arn, empty = _settle(ctx, sfn, sm_arn, {"empty": True, "nothing": []})
    entered = []
    for page in sfn.get_paginator("get_execution_history").paginate(executionArn=empty_arn):
        entered.extend(e["id"] for e in page["events"] if e["type"] == "PassStateEntered"
                       and e["stateEnteredEventDetails"]["name"] == "FromEmpty")
    assert len(entered) == 1, f"expected one PassStateEntered for FromEmpty, got {entered!r}"
    want = (
        "FAILED",
        "States.Runtime",
        f"An error occurred while executing the state 'FromEmpty' (entered at the event id "
        f"#{entered[0]}). There was an error while evaluating the intrinsic function: "
        f"{_EMPTY_CALL}. Invalid arguments in States.ArrayGetItem",
    )
    got = (empty["status"], empty.get("error"), empty.get("cause"))
    assert got == want, f"index 0 of an empty array: expected {want!r}, got {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
