"""intrinsic-array-partition-without-arguments-fails-execution-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "intrinsic-array-partition-without-arguments-fails-execution-rejected"
GROUP = "intrinsic_functions"
SERVICES = ["stepfunctions"]

_EMPTY_CALL = "States.ArrayPartition()"
_FULL_CALL = "States.ArrayPartition($.list, $.width)"
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}


def _wait_s(ctx, ceiling: float) -> float:
    """How long one wait may run: ``ceiling``, cut to what the runner still allows."""
    left = ctx.time_left()
    return ceiling if left is None else max(5.0, min(ceiling, left - 30.0))


def _undo(fn, *missing: str):
    """Cleanup calling ``fn``; returns quietly only when AWS says the resource is already gone."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return call


def _definition() -> str:
    """Route on $.mode to a Pass state calling ArrayPartition bare or with both operands."""
    return json.dumps({
        "StartAt": "Route",
        "States": {
            "Route": {"Type": "Choice", "Default": "Full",
                      "Choices": [{"Variable": "$.mode", "StringEquals": "bare",
                                   "Next": "Bare"}]},
            "Bare": {"Type": "Pass", "Parameters": {"chunks.$": _EMPTY_CALL}, "Next": "Tail"},
            "Full": {"Type": "Pass", "Parameters": {"chunks.$": _FULL_CALL}, "Next": "Tail"},
            "Tail": {"Type": "Pass", "End": True},
        },
    })


def _drop_machine(ctx, sfn, arn: str) -> None:
    """Delete the machine, then read it until it is gone or DELETING with nothing running."""
    sfn.delete_state_machine(stateMachineArn=arn)
    stop = time.monotonic() + _wait_s(ctx, 120.0)
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
            busy = sfn.list_executions(stateMachineArn=arn, statusFilter="RUNNING")["executions"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if status == "DELETING" and not busy:
            return
        if time.monotonic() > stop:
            raise AssertionError(f"state machine still describable after delete: {arn!r}")
        time.sleep(2)


def _create_machine(ctx, sfn, role_arn: str) -> str:
    """Create the machine, retrying while the new role's trust is not yet visible to the service."""
    name = ctx.unique_name("sim2real-sfn-part0-")
    for attempt in range(8):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=_definition(), roleArn=role_arn, type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}])["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_undo(lambda: _drop_machine(ctx, sfn, arn), "StateMachineDoesNotExist"))
    return arn


def _run_to_end(ctx, sfn, machine: str, payload: dict) -> tuple[dict, list]:
    """Start one execution and return its terminal description and its full history."""
    ex = sfn.start_execution(stateMachineArn=machine, name=ctx.unique_name("run-"),
                             input=json.dumps(payload))["executionArn"]
    stop = time.monotonic() + _wait_s(ctx, 120.0)
    while True:
        desc = sfn.describe_execution(executionArn=ex)
        if desc["status"] != "RUNNING":
            break
        if time.monotonic() > stop:
            raise AssertionError(f"execution still RUNNING after the wait for {payload!r}")
        time.sleep(1)
    events = [e for page in sfn.get_paginator("get_execution_history").paginate(executionArn=ex)
              for e in page["events"]]
    return desc, events


def _entered(events: list) -> list:
    return [(e["id"], e["stateEnteredEventDetails"]["name"]) for e in events
            if e["type"].endswith("StateEntered")]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """States.ArrayPartition with no arguments at all is accepted in the definition but fails the
    execution with States.Runtime inside its state; the two-operand call beside it chunks the array.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/intrinsic-functions.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    role = ctx.unique_name("sim2real-sfn-part0-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    machine = _create_machine(ctx, sfn, role_arn)

    stored = json.loads(sfn.describe_state_machine(stateMachineArn=machine)["definition"])
    assert stored["States"]["Bare"]["Parameters"] == {"chunks.$": _EMPTY_CALL}, (
        f"the stored Bare state differs from the one sent: {stored['States']['Bare']!r}")

    good = {"mode": "full", "list": ["a", "b", "c", "d", "e", "f", "g"], "width": 3}
    desc, _ = _run_to_end(ctx, sfn, machine, good)
    assert desc["status"] == "SUCCEEDED", (
        f"the two-operand call must succeed, got {desc['status']!r} "
        f"error={desc.get('error')!r} cause={desc.get('cause')!r}")
    assert json.loads(desc["output"]) == {"chunks": [["a", "b", "c"], ["d", "e", "f"], ["g"]]}, (
        f"seven items in chunks of three gave {desc.get('output')!r}")

    desc, events = _run_to_end(ctx, sfn, machine, {"mode": "bare", "list": [1, 2], "width": 1})
    names = _entered(events)
    assert [n for _, n in names] == ["Route", "Bare"], f"states entered were {names!r}"
    got = (desc["status"], desc.get("error"))
    assert got == ("FAILED", "States.Runtime"), (
        f"the bare call must fail with States.Runtime, got {got!r}")
    cause = desc.get("cause") or ""
    for part in ("'Bare'", _EMPTY_CALL, "Invalid arguments in States.ArrayPartition"):
        assert part in cause, f"the failure cause lacks {part!r}: {cause!r}"
    assert desc.get("output") is None, f"the failed run carried output {desc.get('output')!r}"
    assert not [e for e in events if e["type"] == "PassStateExited"], (
        "the failing state must not exit, but the history holds a PassStateExited")
    assert events[-1]["type"] == "ExecutionFailed", (
        f"the history must end in ExecutionFailed, got {events[-1]['type']!r}")

    again, _ = _run_to_end(ctx, sfn, machine, good)
    assert again["status"] == "SUCCEEDED", (
        f"the control run after the failure ended {again['status']!r}: {again.get('cause')!r}")
    assert json.loads(again["output"]) == {"chunks": [["a", "b", "c"], ["d", "e", "f"], ["g"]]}, (
        f"the control run after the failure gave {again.get('output')!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
