"""retry-exhausted-into-catch-with-null-result-path-keeps-raw-state-input."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "retry-exhausted-into-catch-with-null-result-path-keeps-raw-state-input"
GROUP = "error_handling"
SERVICES = ["stepfunctions"]

_ASSUME_BY_STATES = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})

_FIRST_WAIT_S = 2
_BACKOFF = 3
_RETRIES = 2
_ERROR = "Ledger.Unbalanced"


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _definition() -> dict:
    return {
        "StartAt": "Reconcile",
        "States": {
            "Reconcile": {
                "Type": "Parallel",
                "Parameters": {"ledger.$": "$.ledger", "reshaped": True},
                "Branches": [{
                    "StartAt": "Refuse",
                    "States": {"Refuse": {
                        "Type": "Fail", "Error": _ERROR, "Cause": "debits and credits differ",
                    }},
                }],
                "Retry": [{
                    "ErrorEquals": [_ERROR],
                    "IntervalSeconds": _FIRST_WAIT_S,
                    "BackoffRate": _BACKOFF,
                    "MaxAttempts": _RETRIES,
                }],
                "Catch": [{"ErrorEquals": [_ERROR], "ResultPath": None, "Next": "Handled"}],
                "Next": "Unreachable",
            },
            "Handled": {"Type": "Pass", "End": True},
            "Unreachable": {"Type": "Pass", "Result": {"unreachable": True}, "End": True},
        },
    }


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on any error but the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _deadline(ctx, want_s: float) -> float:
    """A monotonic deadline at most ``want_s`` away and never past the check's remaining time."""
    return time.monotonic() + max(5.0, min(want_s, _time_left(ctx) - 20.0))


def _make_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-sfn-retry-")
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=_ASSUME_BY_STATES,
        Description=f"sim2real {CHECK}", Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _drop_machine(ctx, sfn, arn: str) -> None:
    """Delete the machine and wait until it is gone or DELETING, so its role outlives its use."""
    sfn.delete_state_machine(stateMachineArn=arn)
    end = time.monotonic() + max(55.0, min(300.0, _time_left(ctx) - 20.0))
    while True:
        try:
            # Every execution has ended by now, so a DELETING machine no longer uses its role.
            if sfn.describe_state_machine(stateMachineArn=arn).get("status") == "DELETING":
                return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > end:
            raise AssertionError("the state machine was still ACTIVE after its delete")
        time.sleep(2)


def _make_machine(ctx, sfn, role_arn: str) -> str:
    name = ctx.unique_name("sim2real-sfn-retry-")
    for attempt in range(8):
        try:
            arn = sfn.create_state_machine(
                name=name, roleArn=role_arn, definition=json.dumps(_definition()),
                type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # A role created moments ago may not be assumable by the service yet.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(lambda a=arn: _drop_machine(ctx, sfn, a))
    return arn


def _stop_if_running(sfn, exec_arn: str) -> None:
    if sfn.describe_execution(executionArn=exec_arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=exec_arn)


def _finish(ctx, sfn, exec_arn: str) -> dict:
    end = _deadline(ctx, 120.0)
    while True:
        described = sfn.describe_execution(executionArn=exec_arn)
        if described["status"] != "RUNNING":
            return described
        if time.monotonic() > end:
            raise AssertionError(f"the execution was still RUNNING at the deadline: {described!r}")
        time.sleep(1)


def _history(sfn, exec_arn: str) -> list:
    events = []
    for page in sfn.get_paginator("get_execution_history").paginate(executionArn=exec_arn):
        events.extend(page["events"])
    return events


# timing:real-time — workflow: 6 s https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "dp:api", "plane:data",
      "timing:real-time")
def run(ctx) -> None:
    """A retried Parallel state is attempted MaxAttempts+1 times with BackoffRate-grown waits,
    then a Catch with ResultPath null hands on the state's raw input, not its Parameters view.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/input-output-resultpath.html
    """
    sfn = ctx.client("stepfunctions")
    role_arn = _make_role(ctx)
    sm_arn = _make_machine(ctx, sfn, role_arn)

    raw_input = {"ledger": {"id": "L-7", "lines": [3, -3, 1]}, "operator": "night-shift"}
    exec_arn = sfn.start_execution(stateMachineArn=sm_arn, input=json.dumps(raw_input))["executionArn"]
    ctx.on_cleanup(lambda a=exec_arn: _stop_if_running(sfn, a))
    final = _finish(ctx, sfn, exec_arn)
    assert final["status"] == "SUCCEEDED", (
        f"a caught failure must let the execution succeed, got {final['status']!r}: "
        f"error={final.get('error')!r}"
    )
    output = json.loads(final["output"])
    assert output == raw_input, (
        f"ResultPath null must pass on the state's raw input {raw_input!r}, got {output!r}"
    )

    events = _history(sfn, exec_arn)
    started = [e for e in events if e["type"] == "ParallelStateStarted"]
    refused = [e for e in events if e["type"] == "FailStateEntered"]
    failed = [e for e in events if e["type"] == "ParallelStateFailed"]
    assert len(started) == _RETRIES + 1, (
        f"MaxAttempts={_RETRIES} means {_RETRIES + 1} attempts, history shows {len(started)} starts"
    )
    assert len(refused) == _RETRIES + 1, (
        f"each of the {_RETRIES + 1} attempts must reach the Fail state, history shows {len(refused)}"
    )
    assert len(failed) == 1 and failed[0]["id"] > refused[-1]["id"], (
        f"the state must fail once, after its last attempt; history shows {len(failed)} failures"
    )

    branch_inputs = [json.loads(e["stateEnteredEventDetails"]["input"]) for e in refused]
    view = {"ledger": raw_input["ledger"], "reshaped": True}
    assert branch_inputs == [view] * (_RETRIES + 1), (
        f"every attempt's branch must receive the Parameters view {view!r}, got {branch_inputs!r}"
    )

    for k in range(_RETRIES):
        retry_start = started[k + 1]
        assert refused[k]["id"] < retry_start["id"], (
            f"retry {k + 1} (event {retry_start['id']}) must follow attempt {k + 1}'s failure "
            f"(event {refused[k]['id']})"
        )
        waited = (retry_start["timestamp"] - refused[k]["timestamp"]).total_seconds()
        floor = _FIRST_WAIT_S * _BACKOFF ** k
        if floor < 5:
            continue  # only a wait of 5 s or more is graded against wall-clock event timestamps
        assert waited >= floor - 0.5, (
            f"retry {k + 1} must wait at least {floor} s after the failure, it waited {waited:.3f} s"
        )

    entered = [e["stateEnteredEventDetails"]["name"] for e in events if "stateEnteredEventDetails" in e]
    assert "Handled" in entered and "Unreachable" not in entered, (
        f"the catcher must route to Handled and never to the success path, entered {entered!r}"
    )
    exited = [e for e in events if e["type"] == "ParallelStateExited"]
    assert len(exited) == 1 and json.loads(exited[0]["stateExitedEventDetails"]["output"]) == raw_input, (
        f"the caught state must exit once with its raw input as output, got {exited!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
