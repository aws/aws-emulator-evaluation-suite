"""retry-full-jitter-waits-stay-under-maxdelayseconds-cap."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "retry-full-jitter-waits-stay-under-maxdelayseconds-cap"
GROUP = "error_handling"
SERVICES = ["stepfunctions"]

_FAULT = "Probe.Jittered"
_INTERVAL = 3
_RATE = 5.0
_CAP = 4
_ATTEMPTS = 3
# Scheduling slack on each wait; the unclamped ceilings (15 s, 75 s) sit far above cap + slack.
_SLACK_S = 5.0


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """With JitterStrategy FULL and MaxDelaySeconds, a retrier runs MaxAttempts retries and each
    randomized wait stays within min(IntervalSeconds*BackoffRate^n, MaxDelaySeconds).

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
    """
    sfn = ctx.client("stepfunctions")
    role_arn = _execution_role(ctx)
    machine = _create_machine(ctx, sfn, ctx.unique_name("sim2real-sfn-jit-"), _definition(),
                              role_arn)
    run_arn = _start(ctx, sfn, machine, {})
    end = _terminal(ctx, sfn, run_arn)
    assert (end["status"], end.get("error")) == ("FAILED", _FAULT), (
        f"the execution must fail with {_FAULT!r} once the retries are spent; got "
        f"status={end['status']!r} error={end.get('error')!r}"
    )

    stamps = _fail_entries(sfn, run_arn)
    assert len(stamps) == _ATTEMPTS + 1, (
        f"MaxAttempts={_ATTEMPTS} must run the branch {_ATTEMPTS + 1} times; the Fail state "
        f"was entered {len(stamps)} times"
    )
    waits = [(b - a).total_seconds() for a, b in zip(stamps, stamps[1:])]
    ceilings = [min(_INTERVAL * _RATE ** n, _CAP) for n in range(_ATTEMPTS)]
    for n, (wait, ceiling) in enumerate(zip(waits, ceilings)):
        assert 0 <= wait <= ceiling + _SLACK_S, (
            f"retry wait {n + 1} must lie within [0, {ceiling} s] plus {_SLACK_S} s of slack; "
            f"measured waits {[round(w, 2) for w in waits]!r}"
        )


def _definition() -> str:
    """A Parallel state whose single branch always fails, under a jittered, capped retrier."""
    branch = {"StartAt": "Raise", "States": {"Raise": {
        "Type": "Fail", "Error": _FAULT, "Cause": "branch always fails"}}}
    retrier = {"ErrorEquals": [_FAULT], "IntervalSeconds": _INTERVAL, "BackoffRate": _RATE,
               "MaxAttempts": _ATTEMPTS, "MaxDelaySeconds": _CAP, "JitterStrategy": "FULL"}
    return json.dumps({"StartAt": "Split", "States": {"Split": {
        "Type": "Parallel", "Branches": [branch], "Retry": [retrier], "End": True}}})


def _teardown(undo, *gone):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise
    return run_undo


def _execution_role(ctx) -> str:
    """A role only Step Functions may assume; Parallel and Fail states need no permissions."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-sfn-jit-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _delete_machine(sfn, arn: str) -> None:
    """Delete, then wait until describe reports DELETING or not found, so its role outlives it.

    A deleted state machine can stay DELETING for minutes; it never runs again in that status.
    """
    sfn.delete_state_machine(stateMachineArn=arn)
    for _ in range(15):
        try:
            if sfn.describe_state_machine(stateMachineArn=arn)["status"] == "DELETING":
                return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        time.sleep(2)
    raise AssertionError("state machine neither DELETING nor gone 30 s after DeleteStateMachine")


def _create_machine(ctx, sfn, name: str, definition: str, role_arn: str) -> str:
    """CreateStateMachine, retried with backoff only while the new role is not yet assumable."""
    pause = 1.0
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=definition, roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}])["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 8.0)
            continue
        ctx.on_cleanup(lambda a=arn: _delete_machine(sfn, a))
        return arn
    raise AssertionError("CreateStateMachine retries ended without a result")


def _start(ctx, sfn, machine_arn: str, payload: dict) -> str:
    arn = sfn.start_execution(stateMachineArn=machine_arn,
                              input=json.dumps(payload))["executionArn"]
    ctx.on_cleanup(lambda a=arn: _stop_if_running(sfn, a))
    return arn


def _stop_if_running(sfn, arn: str) -> None:
    if sfn.describe_execution(executionArn=arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=arn)


def _terminal(ctx, sfn, arn: str) -> dict:
    left = ctx.time_left()
    deadline = time.monotonic() + (90.0 if left is None else max(5.0, min(90.0, left - 10.0)))
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING at its deadline; last read {desc!r}")
        time.sleep(1)


def _fail_entries(sfn, arn: str) -> list:
    """Timestamps of each FailStateEntered event, one per attempt, in id order."""
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=arn)
    events = sorted((e for page in pages for e in page["events"]), key=lambda e: e["id"])
    return [e["timestamp"] for e in events if e["type"] == "FailStateEntered"]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
