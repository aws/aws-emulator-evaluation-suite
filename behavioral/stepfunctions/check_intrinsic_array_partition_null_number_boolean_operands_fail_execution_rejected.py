"""intrinsic-array-partition-null-number-boolean-operands-fail-execution-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "intrinsic-array-partition-null-number-boolean-operands-fail-execution-rejected"
GROUP = "intrinsic_functions"
SERVICES = ["stepfunctions"]

_CALL = "States.ArrayPartition($.seq, $.per)"
_SEQ = [10, 20, 30, 40, 50]
# Each case leaves one operand legal and gives the other a JSON type the function does not take.
_WRONG = {
    "null array": {"seq": None, "per": 2},
    "number array": {"seq": 42, "per": 2},
    "boolean array": {"seq": True, "per": 2},
    "boolean chunk size": {"seq": _SEQ, "per": True},
    "null chunk size": {"seq": _SEQ, "per": None},
    "array chunk size": {"seq": _SEQ, "per": [2]},
}


def _limit(ctx, most: float) -> float:
    """Seconds a single wait may take, never past what the runner has left."""
    left = ctx.time_left()
    return most if left is None else max(5.0, min(most, left - 30.0))


def _cleanup(fn, *gone_codes: str):
    """Teardown running ``fn``; any error but the resource's own not-found code propagates."""

    def go() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return go


def _retire(ctx, sfn, arn: str) -> None:
    """Delete the machine and poll until it is gone or DELETING with no execution running."""
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + _limit(ctx, 120.0)
    while True:
        try:
            state = sfn.describe_state_machine(stateMachineArn=arn)["status"]
            live = sfn.list_executions(stateMachineArn=arn, statusFilter="RUNNING")["executions"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if state == "DELETING" and not live:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"machine neither gone nor idle-DELETING, status {state!r}")
        time.sleep(2)


def _machine(ctx, sfn, role_arn: str) -> str:
    """A machine whose first state partitions $.seq by $.per, then hands off to a second state."""
    body = json.dumps({
        "StartAt": "Split",
        "States": {
            "Split": {"Type": "Pass", "Parameters": {"parts.$": _CALL}, "Next": "Keep"},
            "Keep": {"Type": "Pass", "End": True},
        },
    })
    name = ctx.unique_name("sim2real-sfn-parttype-")
    for attempt in range(8):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=body, roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}])["stateMachineArn"]
            break
        except ClientError as exc:
            # A just-created role can be refused until its trust policy propagates.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_cleanup(lambda: _retire(ctx, sfn, arn), "StateMachineDoesNotExist"))
    return arn


def _execute(ctx, sfn, machine: str, doc: dict) -> tuple[dict, list]:
    """Run ``doc`` through the machine; the terminal description and the event history."""
    arn = sfn.start_execution(stateMachineArn=machine, name=ctx.unique_name("x-"),
                              input=json.dumps(doc))["executionArn"]
    deadline = time.monotonic() + _limit(ctx, 120.0)
    desc = sfn.describe_execution(executionArn=arn)
    while desc["status"] == "RUNNING":
        if time.monotonic() > deadline:
            raise AssertionError(f"execution for {doc!r} did not finish within the wait")
        time.sleep(1)
        desc = sfn.describe_execution(executionArn=arn)
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=arn)
    return desc, [e for p in pages for e in p["events"]]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """States.ArrayPartition fails the execution with States.Runtime in its state when its array
    operand is null, a number or a boolean, or its chunk size is a boolean, null or an array.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/intrinsic-functions.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    role = ctx.unique_name("sim2real-sfn-parttype-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_cleanup(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    machine = _machine(ctx, sfn, role_arn)

    legal = {"seq": _SEQ, "per": 2}
    ok, _ = _execute(ctx, sfn, machine, legal)
    assert ok["status"] == "SUCCEEDED", (
        f"partitioning an array by 2 must succeed, got {ok['status']!r} cause={ok.get('cause')!r}")
    assert json.loads(ok["output"]) == {"parts": [[10, 20], [30, 40], [50]]}, (
        f"five items in chunks of two gave {ok.get('output')!r}")

    for label, doc in _WRONG.items():
        desc, events = _execute(ctx, sfn, machine, doc)
        entered = [(e["id"], e["stateEnteredEventDetails"]["name"]) for e in events
                   if e["type"] == "PassStateEntered"]
        assert [n for _, n in entered] == ["Split"], f"{label}: states entered were {entered!r}"
        got = (desc["status"], desc.get("error"))
        assert got == ("FAILED", "States.Runtime"), (
            f"{label}: expected FAILED with States.Runtime, got {got!r}")
        cause = desc.get("cause") or ""
        for part in ("'Split'", _CALL, "Invalid arguments in States.ArrayPartition"):
            assert part in cause, f"{label}: the failure cause lacks {part!r}: {cause!r}"
        assert desc.get("output") is None, f"{label}: the failed run had output {desc['output']!r}"
        exits = [e["type"] for e in events if e["type"] == "PassStateExited"]
        assert exits == [], f"{label}: the Split state exited despite failing: {exits!r}"

    after, _ = _execute(ctx, sfn, machine, legal)
    assert (after["status"], json.loads(after.get("output") or "null")) == (
        "SUCCEEDED", {"parts": [[10, 20], [30, 40], [50]]}), (
        f"the legal input after the refusals gave {after['status']!r} {after.get('output')!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
