"""parallel-retry-backoff-rate-spaces-fail-state-reruns."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "parallel-retry-backoff-rate-spaces-fail-state-reruns"
GROUP = "error_handling"
SERVICES = ["stepfunctions"]

_ERROR = "Probe.Flaky"
_INTERVAL_S = 6
_BACKOFF = 3
_ATTEMPTS = 2
# IntervalSeconds * BackoffRate**n for each retry n: 6 s, then 18 s.
_WAITS = [_INTERVAL_S * _BACKOFF**n for n in range(_ATTEMPTS)]
_EARLY_S = 0.5
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"}, "Action": "sts:AssumeRole"}
    ],
}


def _definition() -> str:
    """A Parallel state whose only branch always fails, retried by BackoffRate, then caught."""
    return json.dumps(
        {
            "StartAt": "Fanout",
            "States": {
                "Fanout": {
                    "Type": "Parallel",
                    "Branches": [
                        {"StartAt": "Breaks", "States": {"Breaks": {"Type": "Fail", "Error": _ERROR, "Cause": "always"}}}
                    ],
                    "Retry": [
                        {
                            "ErrorEquals": [_ERROR],
                            "IntervalSeconds": _INTERVAL_S,
                            "BackoffRate": _BACKOFF,
                            "MaxAttempts": _ATTEMPTS,
                        }
                    ],
                    "Catch": [{"ErrorEquals": [_ERROR], "ResultPath": "$.caught", "Next": "Recovered"}],
                    "End": True,
                },
                "Recovered": {"Type": "Pass", "End": True},
            },
        }
    )


def _undo(fn, *gone: str):
    """A cleanup that runs ``fn`` and raises on every error but the resource's own not-found."""

    def run_it() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return run_it


def _delete_role_after(iam, sfn, role: str, machines: list) -> None:
    """Delete ``role`` only once every machine made with it is gone; raise, keeping it, if one lingers."""
    deadline = time.monotonic() + 45.0
    for arn in machines:
        while True:
            try:
                sfn.describe_state_machine(stateMachineArn=arn)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                    break
                raise
            if time.monotonic() > deadline:
                raise AssertionError(f"role {role} kept: a state machine it serves is still deleting")
            time.sleep(2)
    try:
        iam.delete_role(RoleName=role)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _stop_if_running(sfn, arn: str) -> None:
    if sfn.describe_execution(executionArn=arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=arn)


def _create(ctx, sfn, name: str, role_arn: str, machines: list) -> str:
    """CreateStateMachine, waiting out only the AccessDeniedException of a role IAM has not propagated."""
    delay = 1.0
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=_definition(), roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 8.0)
            continue
        machines.append(arn)
        ctx.on_cleanup(_undo(lambda a=arn: sfn.delete_state_machine(stateMachineArn=a), "StateMachineDoesNotExist"))
        return arn
    raise AssertionError("unreachable")


def _finish(ctx, sfn, arn: str) -> dict:
    """Poll DescribeExecution until the execution leaves RUNNING, inside the check's remaining time."""
    left = ctx.time_left()
    deadline = time.monotonic() + min(120.0, (left - 15.0) if left else 120.0)
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError("the execution was still RUNNING when its wait ran out")
        time.sleep(1)


def _retire(ctx, sfn, arn: str) -> None:
    """Delete a state machine and poll, inside the check's remaining time, until describe says it is gone."""
    sfn.delete_state_machine(stateMachineArn=arn)
    left = ctx.time_left()
    deadline = time.monotonic() + ((left - 60.0) if left else 600.0)
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
                raise
            return
        if time.monotonic() > deadline:
            raise AssertionError("the deleted state machine was still described when the wait ran out")
        time.sleep(2)


# timing:real-time — workflow: 24 s https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "dp:api", "plane:data", "timing:real-time")
def run(ctx) -> None:
    """A Parallel state failed by its branch's Fail state reruns MaxAttempts times, each wait
    IntervalSeconds times BackoffRate to the retry's power, before its Catch takes over.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")

    role = ctx.unique_name("sim2real-sfn-bko-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    machines: list = []
    ctx.on_cleanup(lambda r=role: _delete_role_after(iam, sfn, r, machines))

    machine = _create(ctx, sfn, ctx.unique_name("sim2real-sfn-bko-"), role_arn, machines)
    execution = sfn.start_execution(stateMachineArn=machine, input=json.dumps({"order": 7}))["executionArn"]
    ctx.on_cleanup(_undo(lambda e=execution: _stop_if_running(sfn, e), "ExecutionDoesNotExist"))

    desc = _finish(ctx, sfn, execution)
    assert desc["status"] == "SUCCEEDED", f"the caught execution ended {desc['status']!r}, not SUCCEEDED"
    output = json.loads(desc["output"])
    assert output.get("order") == 7, f"the Catch did not keep the state input: output {output!r}"
    assert output.get("caught", {}).get("Error") == _ERROR, (
        f"the Catch's ResultPath holds {output.get('caught')!r}, expected Error {_ERROR!r}"
    )

    events = [e for p in sfn.get_paginator("get_execution_history").paginate(executionArn=execution)
              for e in p["events"]]
    started = [e["timestamp"] for e in events if e["type"] == "ParallelStateStarted"]
    failed = [e["timestamp"] for e in events if e["type"] == "FailStateEntered"]
    kinds = [e["type"] for e in events]
    assert len(started) == _ATTEMPTS + 1, (
        f"MaxAttempts={_ATTEMPTS} must start the Parallel state {_ATTEMPTS + 1} times; "
        f"saw {len(started)} in history {kinds!r}"
    )
    assert len(failed) == _ATTEMPTS + 1, (
        f"each of the {_ATTEMPTS + 1} runs must reach the Fail state; saw {len(failed)} in {kinds!r}"
    )
    assert kinds.count("ParallelStateFailed") == 1, (
        f"only the exhausted last run may fail the Parallel state; history {kinds!r}"
    )
    assert kinds.count("PassStateEntered") == 1, f"the Catch target must run once; history {kinds!r}"

    waits = [(started[n + 1] - failed[n]).total_seconds() for n in range(_ATTEMPTS)]
    for n, (seen, want) in enumerate(zip(waits, _WAITS)):
        # A retry never starts before its interval; the slack only absorbs scheduling delay.
        assert seen >= want - _EARLY_S, (
            f"retry {n + 1} waited {seen:.2f}s; IntervalSeconds*BackoffRate^{n} is {want}s"
        )

    _retire(ctx, sfn, machine)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
