"""retry-maxattempts-zero-retrier-shadows-later-catch-all-retrier."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "retry-maxattempts-zero-retrier-shadows-later-catch-all-retrier"
GROUP = "error_handling"
SERVICES = ["stepfunctions"]

_NEVER = "Probe.NeverRetried"
_OTHER = "Probe.Retried"
_CATCH_ALL_ATTEMPTS = 2


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """An error matched first by a MaxAttempts 0 retrier runs once and fails even though a
    later States.ALL retrier would retry it; any other error takes the States.ALL retries.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
    """
    sfn = ctx.client("stepfunctions")
    role_arn = _execution_role(ctx)
    machine = _create_machine(ctx, sfn, ctx.unique_name("sim2real-sfn-ma0-"), _definition(),
                              role_arn)

    # The legal neighbour: an error only the States.ALL retrier matches.
    retried = _start(ctx, sfn, machine, {"fault": _OTHER})
    retried_end = _terminal(ctx, sfn, retried)
    assert (retried_end["status"], retried_end.get("error")) == ("FAILED", _OTHER), (
        f"the execution must fail with {_OTHER!r} after its retries; got "
        f"status={retried_end['status']!r} error={retried_end.get('error')!r}"
    )
    retried_types = _event_types(sfn, retried)
    runs = retried_types.count("FailStateEntered")
    assert runs == _CATCH_ALL_ATTEMPTS + 1, (
        f"States.ALL with MaxAttempts={_CATCH_ALL_ATTEMPTS} must run the branch "
        f"{_CATCH_ALL_ATTEMPTS + 1} times; it ran {runs} times in {retried_types!r}"
    )

    once = _start(ctx, sfn, machine, {"fault": _NEVER})
    once_end = _terminal(ctx, sfn, once)
    assert (once_end["status"], once_end.get("error")) == ("FAILED", _NEVER), (
        f"the MaxAttempts 0 error must fail the execution as {_NEVER!r}; got "
        f"status={once_end['status']!r} error={once_end.get('error')!r}"
    )
    once_types = _event_types(sfn, once)
    assert once_types.count("FailStateEntered") == 1, (
        f"a MaxAttempts 0 retrier must never retry, and must stop the scan before the later "
        f"States.ALL retrier; the branch ran {once_types.count('FailStateEntered')} times in "
        f"{once_types!r}"
    )
    assert once_types.count("ParallelStateStarted") == 1, (
        f"the Parallel state must start once when its error is never retried; history was "
        f"{once_types!r}"
    )


def _definition() -> str:
    """A Parallel state whose branch fails with the error name the execution input carries."""
    branch = {"StartAt": "Raise", "States": {"Raise": {
        "Type": "Fail", "ErrorPath": "$.fault", "Cause": "branch raises its input's error"}}}
    retry = [
        {"ErrorEquals": [_NEVER], "MaxAttempts": 0},
        {"ErrorEquals": ["States.ALL"], "IntervalSeconds": 1, "BackoffRate": 1.0,
         "MaxAttempts": _CATCH_ALL_ATTEMPTS},
    ]
    return json.dumps({"StartAt": "Split", "States": {"Split": {
        "Type": "Parallel", "Branches": [branch], "Retry": retry, "End": True}}})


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
    name = ctx.unique_name("sim2real-sfn-ma0-role-")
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


def _event_types(sfn, arn: str) -> list:
    """Every history event type in id order."""
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=arn)
    events = sorted((e for page in pages for e in page["events"]), key=lambda e: e["id"])
    return [e["type"] for e in events]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
