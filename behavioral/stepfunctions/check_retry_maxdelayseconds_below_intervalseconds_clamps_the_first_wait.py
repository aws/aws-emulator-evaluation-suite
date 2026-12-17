"""retry-maxdelayseconds-below-intervalseconds-clamps-the-first-wait."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "retry-maxdelayseconds-below-intervalseconds-clamps-the-first-wait"
GROUP = "retry"
SERVICES = ["stepfunctions"]

_CAPPED = "Fanout"
_UNCAPPED = "Fallback"
_ERROR = "Branch.Broken"
_INTERVAL_S = 20
_CEILING_S = 6
_RETRIES = 2


def _definition() -> str:
    """Two Parallel states whose only branch fails, retried at one interval: the first with a cap
    below that interval, the one its Catch leads to without a cap."""
    def branch(stop: str) -> dict:
        return {"StartAt": stop, "States": {stop: {"Type": "Fail", "Error": _ERROR, "Cause": "branch gave up"}}}

    retrier = {"ErrorEquals": [_ERROR], "IntervalSeconds": _INTERVAL_S, "BackoffRate": 1.0}
    return json.dumps({
        "StartAt": _CAPPED,
        "States": {
            _CAPPED: {
                "Type": "Parallel",
                "Branches": [branch("Stop")],
                "Retry": [{**retrier, "MaxDelaySeconds": _CEILING_S, "MaxAttempts": _RETRIES}],
                "Catch": [{"ErrorEquals": [_ERROR], "Next": _UNCAPPED}],
                "End": True,
            },
            _UNCAPPED: {
                "Type": "Parallel",
                "Branches": [branch("Halt")],
                "Retry": [{**retrier, "MaxAttempts": 1}],
                "End": True,
            },
        },
    })


def _only_missing(undo, *missing: str):
    """A cleanup running ``undo`` that tolerates nothing but the resource's own not-found codes."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return go


def _remove_machine(sfn, arn: str) -> None:
    """DeleteStateMachine, tolerating only a machine that is already gone."""
    _only_missing(lambda: sfn.delete_state_machine(stateMachineArn=arn), "StateMachineDoesNotExist")()


def _make_machine(sfn, name: str, role_arn: str) -> str:
    """CreateStateMachine, backing off only while IAM has not yet let Step Functions assume the role."""
    pause = 1.0
    for attempt in range(10):
        try:
            return sfn.create_state_machine(
                name=name, definition=_definition(), roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    raise AssertionError("the role never became assumable by Step Functions")


def _settled(sfn, execution_arn: str, ctx) -> dict:
    """DescribeExecution once the execution has left RUNNING."""
    left = ctx.time_left()
    cap = 180.0 if left is None else max(5.0, min(180.0, left - 40))
    stop_at = time.monotonic() + cap
    while True:
        seen = sfn.describe_execution(executionArn=execution_arn)
        if seen["status"] != "RUNNING":
            return seen
        if time.monotonic() > stop_at:
            raise AssertionError(f"execution still RUNNING after {cap:.0f} s")
        time.sleep(1)


def _history(sfn, execution_arn: str) -> list:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=execution_arn)
    return [event for page in pages for event in page["events"]]


def _drop_role_after_machines(iam, sfn, role: str, machines: list) -> None:
    """Delete ``role`` only when none of ``machines`` reads back any more; otherwise keep it and raise."""
    stop_at = time.monotonic() + 45
    for machine in machines:
        while True:
            try:
                sfn.describe_state_machine(stateMachineArn=machine)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
                    raise
                break
            if time.monotonic() > stop_at:
                raise AssertionError("role left in place: a state machine that uses it is still deleting")
            time.sleep(2)
    _only_missing(lambda: iam.delete_role(RoleName=role), "NoSuchEntity")()


def _read_after_delete(sfn, arn: str, ctx) -> tuple:
    """DeleteStateMachine, then the (code, message) a read answers once the machine is gone."""
    sfn.delete_state_machine(stateMachineArn=arn)
    left = ctx.time_left()
    cap = 240.0 if left is None else max(5.0, min(240.0, left - 60))
    stop_at = time.monotonic() + cap
    while True:
        try:
            seen = sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        if time.monotonic() > stop_at:
            raise AssertionError(f"state machine still reads {seen.get('status')!r} {cap:.0f} s after its delete")
        time.sleep(2)


# timing:real-time — workflow: 32 s https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "dp:api", "plane:data", "timing:real-time")
def run(ctx) -> None:
    """A MaxDelaySeconds below IntervalSeconds is accepted and clamps every retry wait, the first
    included, so its retries come sooner than the same IntervalSeconds retried without the cap.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")

    role = ctx.unique_name("sim2real-sfn-clamp-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    owned: list = []
    ctx.on_cleanup(lambda: _drop_role_after_machines(iam, sfn, role, owned))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(role)}", role_arn), (
        f"CreateRole returned Arn {role_arn!r}, not the ARN of role {role!r}"
    )

    name = ctx.unique_name("sim2real-sfn-clamp-")
    machine_arn = _make_machine(sfn, name, role_arn)
    owned.append(machine_arn)
    ctx.on_cleanup(lambda arn=machine_arn: _remove_machine(sfn, arn))
    assert re.fullmatch(
        rf"arn:[^:]+:states:{re.escape(ctx.region)}:{ctx.account}:stateMachine:{re.escape(name)}", machine_arn
    ), f"stateMachineArn has an unexpected form: {machine_arn!r}"

    stored = json.loads(sfn.describe_state_machine(stateMachineArn=machine_arn)["definition"])
    retrier = stored["States"][_CAPPED]["Retry"][0]
    assert (retrier["IntervalSeconds"], retrier["MaxDelaySeconds"]) == (_INTERVAL_S, _CEILING_S), (
        f"stored retrier is {retrier!r}, expected IntervalSeconds {_INTERVAL_S} and MaxDelaySeconds {_CEILING_S}"
    )

    execution_arn = sfn.start_execution(stateMachineArn=machine_arn, input="{}")["executionArn"]
    assert re.fullmatch(
        rf"arn:[^:]+:states:{re.escape(ctx.region)}:{ctx.account}:execution:{re.escape(name)}:[^:]+",
        execution_arn,
    ), f"executionArn has an unexpected form: {execution_arn!r}"

    final = _settled(sfn, execution_arn, ctx)
    assert final["status"] == "FAILED", f"execution ended {final['status']!r}, expected FAILED"
    assert final.get("error") == _ERROR, f"execution error is {final.get('error')!r}, expected {_ERROR!r}"

    events = _history(sfn, execution_arn)
    runs: dict = {}
    entered = None
    for event in events:
        if event["type"] == "ParallelStateEntered":
            entered = event["stateEnteredEventDetails"]["name"]
        elif event["type"] == "ParallelStateStarted":
            runs.setdefault(entered, []).append(event["timestamp"])
    assert sorted(runs) == sorted([_CAPPED, _UNCAPPED]), f"Parallel runs were recorded for states {sorted(runs)!r}"
    assert len(runs[_CAPPED]) == 1 + _RETRIES, (
        f"{len(runs[_CAPPED])} runs of the capped state, expected 1 run plus {_RETRIES} retries"
    )
    assert len(runs[_UNCAPPED]) == 2, f"{len(runs[_UNCAPPED])} runs of the uncapped state, expected 1 run plus 1 retry"
    capped = [(b - a).total_seconds() for a, b in zip(runs[_CAPPED], runs[_CAPPED][1:])]
    uncapped = (runs[_UNCAPPED][1] - runs[_UNCAPPED][0]).total_seconds()
    assert uncapped >= _INTERVAL_S, (
        f"the uncapped retry came {uncapped:.2f} s after its run, before IntervalSeconds {_INTERVAL_S}"
    )
    for n, wait in enumerate(capped, 1):
        assert wait >= _CEILING_S, f"retry {n} came {wait:.2f} s after the last run, before MaxDelaySeconds {_CEILING_S}"
        assert wait < uncapped, (
            f"capped retry {n} waited {wait:.2f} s, no shorter than the {uncapped:.2f} s the same "
            f"IntervalSeconds {_INTERVAL_S} waited without MaxDelaySeconds: the cap did not clamp it; "
            f"capped waits {[round(w, 2) for w in capped]!r}"
        )
    assert events[-1]["type"] == "ExecutionFailed", (
        f"history ends with {events[-1]['type']!r}, expected ExecutionFailed once both retriers ran out"
    )

    gone = _read_after_delete(sfn, machine_arn, ctx)
    assert gone == ("StateMachineDoesNotExist", f"State Machine Does Not Exist: '{machine_arn}'"), (
        f"once deleted, the state machine read back as {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
