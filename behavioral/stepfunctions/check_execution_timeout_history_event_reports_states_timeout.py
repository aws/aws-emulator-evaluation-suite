"""execution-timeout-history-event-reports-states-timeout."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "execution-timeout-history-event-reports-states-timeout"
GROUP = "timeouts"
SERVICES = ["stepfunctions"]

_ASSUME = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "states.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}
# The whole-execution limit; the held branch waits far beyond it.
_LIMIT_S = 3
_HOLD_S = 120


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-sfn-tmo-")
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(_ASSUME),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _remove_machine(sfn, arn: str, budget_s: float = 50) -> None:
    """Delete the machine and poll until it no longer describes, before its role goes."""
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + budget_s
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine still described {budget_s} s after DeleteStateMachine")
        time.sleep(2)


def _machine(ctx, sfn, role_arn: str) -> str:
    definition = {
        "TimeoutSeconds": _LIMIT_S,
        "StartAt": "Route",
        "States": {
            "Route": {
                "Type": "Choice",
                "Choices": [{"Variable": "$.hold", "BooleanEquals": True, "Next": "Hold"}],
                "Default": "Finish",
            },
            "Hold": {"Type": "Wait", "Seconds": _HOLD_S, "Next": "Finish"},
            "Finish": {"Type": "Succeed"},
        },
    }
    name = ctx.unique_name("sim2real-sfn-tmo-")
    # Bounded retry while the new role becomes assumable by Step Functions.
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name,
                definition=json.dumps(definition),
                roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(lambda: _remove_machine(sfn, arn))
    return arn


def _run_to_end(ctx, sfn, machine_arn: str, hold: bool) -> tuple[str, dict]:
    arn = sfn.start_execution(stateMachineArn=machine_arn, input=json.dumps({"hold": hold}))[
        "executionArn"
    ]
    ctx.on_cleanup(
        _teardown(lambda: sfn.stop_execution(executionArn=arn), "ExecutionDoesNotExist")
    )
    deadline = time.monotonic() + 90
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] != "RUNNING":
            return arn, desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution hold={hold!r} still RUNNING after 90 s")
        time.sleep(1)


def _events(sfn, arn: str) -> list:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=arn)
    return [event for page in pages for event in page["events"]]


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A state machine's TimeoutSeconds ends an execution still waiting as TIMED_OUT, and its
    history closes on one ExecutionTimedOut event whose details carry error States.Timeout; a
    run that finishes inside the limit succeeds with no such event.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/statemachine-structure.html
    """
    sfn = ctx.client("stepfunctions")
    machine_arn = _machine(ctx, sfn, _role(ctx))

    control_arn, control = _run_to_end(ctx, sfn, machine_arn, hold=False)
    assert control["status"] == "SUCCEEDED", (
        f"the run that skips the wait should succeed inside {_LIMIT_S} s, got {control['status']!r}"
    )
    control_types = [e["type"] for e in _events(sfn, control_arn)]
    assert "ExecutionTimedOut" not in control_types and control_types[-1] == "ExecutionSucceeded", (
        f"the finished run's history should end ExecutionSucceeded with no timeout: {control_types!r}"
    )

    held_arn, held = _run_to_end(ctx, sfn, machine_arn, hold=True)
    assert held["status"] == "TIMED_OUT", (
        f"the run held past TimeoutSeconds={_LIMIT_S} ended {held['status']!r}, expected TIMED_OUT"
    )
    events = _events(sfn, held_arn)
    types = [e["type"] for e in events]
    timed_out = [e for e in events if e["type"] == "ExecutionTimedOut"]
    assert len(timed_out) == 1 and types[-1] == "ExecutionTimedOut", (
        f"the history should close on exactly one ExecutionTimedOut event: {types!r}"
    )
    details = timed_out[0].get("executionTimedOutEventDetails")
    assert details == {"error": "States.Timeout"}, (
        f"executionTimedOutEventDetails was {details!r}, expected {{'error': 'States.Timeout'}}"
    )
    assert "WaitStateEntered" in types and "WaitStateExited" not in types, (
        f"the timeout should cut the Wait state short, leaving no WaitStateExited: {types!r}"
    )

    _remove_machine(sfn, machine_arn, budget_s=240)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
