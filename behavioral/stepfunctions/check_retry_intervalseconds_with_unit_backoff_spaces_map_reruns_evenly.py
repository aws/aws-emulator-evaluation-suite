"""retry-intervalseconds-with-unit-backoff-spaces-map-reruns-evenly."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "retry-intervalseconds-with-unit-backoff-spaces-map-reruns-evenly"
GROUP = "error_handling"
SERVICES = ["stepfunctions"]

_FAULT = "Probe.Item"
_INTERVAL = 6
_ATTEMPTS = 2
# The default BackoffRate of 2.0 would make the second wait 12 s; 1.0 keeps it at 6 s.
_DOUBLED = 2 * _INTERVAL
_SLACK_S = 5.0


# timing:real-time — workflow: 6 s https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "dp:api", "plane:data",
      "timing:real-time")
def run(ctx) -> None:
    """A retrier on an inline Map state re-runs the Map MaxAttempts times, each re-run at least
    IntervalSeconds after the last, and BackoffRate 1.0 keeps every wait at IntervalSeconds.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
    """
    sfn = ctx.client("stepfunctions")
    role_arn = _execution_role(ctx)
    machine = _create_machine(ctx, sfn, ctx.unique_name("sim2real-sfn-map-"), _definition(),
                              role_arn)
    run_arn = _start(ctx, sfn, machine, {"items": ["only"]})
    end = _terminal(ctx, sfn, run_arn)
    assert (end["status"], end.get("error")) == ("FAILED", _FAULT), (
        f"the Map state must surface its iteration's error {_FAULT!r} once retries are spent; "
        f"got status={end['status']!r} error={end.get('error')!r}"
    )

    stamps = _fail_entries(sfn, run_arn)
    assert len(stamps) == _ATTEMPTS + 1, (
        f"MaxAttempts={_ATTEMPTS} must run the single iteration {_ATTEMPTS + 1} times; the "
        f"Fail state was entered {len(stamps)} times"
    )
    waits = [(b - a).total_seconds() for a, b in zip(stamps, stamps[1:])]
    for n, wait in enumerate(waits):
        assert wait >= _INTERVAL, (
            f"re-run {n + 1} must start no sooner than IntervalSeconds={_INTERVAL} s after the "
            f"failure before it; measured waits {[round(w, 2) for w in waits]!r}"
        )
    assert waits[-1] < _DOUBLED - 1, (
        f"BackoffRate 1.0 must keep the last wait near {_INTERVAL} s, not the {_DOUBLED} s the "
        f"default rate gives; measured waits {[round(w, 2) for w in waits]!r}"
    )
    assert waits[-1] - waits[0] < _SLACK_S, (
        f"with BackoffRate 1.0 the waits must not grow; measured {[round(w, 2) for w in waits]!r}"
    )


def _definition() -> str:
    """An inline Map over the input's items whose iteration always fails."""
    processor = {"ProcessorConfig": {"Mode": "INLINE"}, "StartAt": "Raise", "States": {
        "Raise": {"Type": "Fail", "Error": _FAULT, "Cause": "iteration always fails"}}}
    retrier = {"ErrorEquals": [_FAULT], "IntervalSeconds": _INTERVAL, "BackoffRate": 1.0,
               "MaxAttempts": _ATTEMPTS}
    return json.dumps({"StartAt": "Each", "States": {"Each": {
        "Type": "Map", "ItemsPath": "$.items", "ItemProcessor": processor,
        "Retry": [retrier], "End": True}}})


def _teardown(undo, *gone):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise
    return run_undo


def _execution_role(ctx) -> str:
    """A role only Step Functions may assume; Map and Fail states need no permissions."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-sfn-map-role-")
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
