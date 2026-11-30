"""map-tolerated-failure-count-holds-at-limit-and-fails-one-past-it."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "map-tolerated-failure-count-holds-at-limit-and-fails-one-past-it"
GROUP = "distributed_map"
SERVICES = ["stepfunctions"]

_ASSUME_BY_STATES = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})

_TOLERATED = 1
_THRESHOLD_ERROR = "States.ExceedToleratedFailureThreshold"
_TERMINAL = ("SUCCEEDED", "FAILED", "ABORTED")


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _definition() -> dict:
    """A Distributed Map whose child fails each parcel not marked sealed."""
    return {
        "StartAt": "Inspect",
        "States": {"Inspect": {
            "Type": "Map",
            "Label": "Parcels",
            "ItemsPath": "$.parcels",
            "ToleratedFailureCount": _TOLERATED,
            "ItemProcessor": {
                "ProcessorConfig": {"Mode": "DISTRIBUTED", "ExecutionType": "STANDARD"},
                "StartAt": "Sealed?",
                "States": {
                    "Sealed?": {
                        "Type": "Choice",
                        "Choices": [{"Variable": "$.sealed", "BooleanEquals": True, "Next": "Accept"}],
                        "Default": "Reject",
                    },
                    "Accept": {"Type": "Pass", "End": True},
                    "Reject": {"Type": "Fail", "Error": "Parcel.Unsealed", "Cause": "seal missing"},
                },
            },
            "End": True,
        }},
    }


def _parcels(*sealed: bool) -> str:
    return json.dumps({"parcels": [{"id": f"p{i}", "sealed": s} for i, s in enumerate(sealed)]})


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
    return time.monotonic() + max(5.0, min(want_s, _time_left(ctx) - 30.0))


def _make_role(ctx, machine_name: str) -> str:
    """A role allowed to start and watch only this machine's own child executions."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-sfn-tfcrun-")
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=_ASSUME_BY_STATES,
        Description=f"sim2real {CHECK}", Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    prefix = f"arn:aws:states:{ctx.region}:{ctx.account}"
    iam.put_role_policy(RoleName=name, PolicyName="child-runs", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "states:StartExecution",
             "Resource": f"{prefix}:stateMachine:{machine_name}"},
            {"Effect": "Allow", "Action": ["states:DescribeExecution", "states:StopExecution"],
             "Resource": f"{prefix}:execution:{machine_name}*"},
        ],
    }))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="child-runs"), "NoSuchEntity",
    ))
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


def _make_machine(ctx, sfn, name: str, role_arn: str) -> str:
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


def _stop_and_settle(ctx, sfn, exec_arn: str) -> None:
    """Stop the execution if it still runs, then wait for it and its Map Run to end."""
    if sfn.describe_execution(executionArn=exec_arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=exec_arn)
    _settle(ctx, sfn, exec_arn)


def _settle(ctx, sfn, exec_arn: str) -> tuple[dict, dict | None]:
    """The terminal execution and its terminal Map Run (None when no Map Run started)."""
    end = _deadline(ctx, 240.0)
    while True:
        execution = sfn.describe_execution(executionArn=exec_arn)
        if execution["status"] in _TERMINAL:
            runs = sfn.list_map_runs(executionArn=exec_arn)["mapRuns"]
            if not runs:
                return execution, None
            described = sfn.describe_map_run(mapRunArn=runs[0]["mapRunArn"])
            if described["status"] in _TERMINAL:
                return execution, described
        if time.monotonic() > end:
            raise AssertionError(f"the execution or its Map Run did not end in time: {execution['status']!r}")
        time.sleep(2)


def _execute(ctx, sfn, sm_arn: str, payload: str) -> tuple[dict, dict | None, str]:
    """Run ``payload`` to its end, re-running only while the new role cannot yet be assumed."""
    for attempt in range(8):
        exec_arn = sfn.start_execution(stateMachineArn=sm_arn, input=payload)["executionArn"]
        ctx.on_cleanup(lambda a=exec_arn: _stop_and_settle(ctx, sfn, a))
        execution, map_run = _settle(ctx, sfn, exec_arn)
        # A role created moments ago can be refused to the Map Run's reader and writer for a while.
        if "failed to assume the provided role" not in (execution.get("cause") or ""):
            return execution, map_run, exec_arn
        if attempt == 7:
            raise AssertionError(f"the role never became assumable: {execution.get('cause')!r}")
        time.sleep(min(3 * 2 ** attempt, 20))
    raise AssertionError("unreachable")


def _event_types(sfn, exec_arn: str) -> list:
    types = []
    for page in sfn.get_paginator("get_execution_history").paginate(executionArn=exec_arn):
        types.extend(e["type"] for e in page["events"])
    return types


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """With ToleratedFailureCount 1 a Map Run with one failed item succeeds, and one with two
    fails the execution with States.ExceedToleratedFailureThreshold; item counts say which.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/state-map-distributed.html
    """
    sfn = ctx.client("stepfunctions")
    machine_name = ctx.unique_name("sim2real-sfn-tfcrun-")
    role_arn = _make_role(ctx, machine_name)
    sm_arn = _make_machine(ctx, sfn, machine_name, role_arn)

    control, _, _ = _execute(ctx, sfn, sm_arn, _parcels(True, True))
    assert control["status"] == "SUCCEEDED", (
        f"a Map Run whose items all succeed must succeed, got {control['status']!r} "
        f"error={control.get('error')!r}"
    )

    at_limit, at_run, at_arn = _execute(ctx, sfn, sm_arn, _parcels(True, False, True))
    assert at_limit["status"] == "SUCCEEDED", (
        f"one failed item is within ToleratedFailureCount {_TOLERATED}, yet the execution ended "
        f"{at_limit['status']!r} error={at_limit.get('error')!r}"
    )
    assert at_run is not None, "the at-limit execution listed no Map Run"
    counts = at_run["itemCounts"]
    assert (at_run["status"], counts["succeeded"], counts["failed"], counts["total"]) == ("SUCCEEDED", 2, 1, 3), (
        f"the at-limit Map Run must be SUCCEEDED with 2 succeeded, 1 failed of 3, got "
        f"{at_run['status']!r} {counts!r}"
    )
    assert at_run["toleratedFailureCount"] == _TOLERATED, (
        f"DescribeMapRun must report the definition's ToleratedFailureCount {_TOLERATED}, "
        f"got {at_run['toleratedFailureCount']!r}"
    )
    at_types = _event_types(sfn, at_arn)
    assert "MapRunSucceeded" in at_types and "MapRunFailed" not in at_types, (
        f"the at-limit history must record MapRunSucceeded only, got {at_types!r}"
    )

    past, past_run, past_arn = _execute(ctx, sfn, sm_arn, _parcels(False, True, False))
    assert (past["status"], past.get("error")) == ("FAILED", _THRESHOLD_ERROR), (
        f"two failed items exceed ToleratedFailureCount {_TOLERATED}: expected FAILED with "
        f"{_THRESHOLD_ERROR!r}, got {past['status']!r} error={past.get('error')!r}"
    )
    assert past_run is not None, "the past-limit execution listed no Map Run"
    counts = past_run["itemCounts"]
    assert (past_run["status"], counts["failed"], counts["total"]) == ("FAILED", 2, 3), (
        f"the past-limit Map Run must be FAILED with 2 failed of 3, got {past_run['status']!r} {counts!r}"
    )
    assert counts["succeeded"] + counts["aborted"] == 1 and counts["pending"] == counts["running"] == 0, (
        f"the sealed parcel must end succeeded or aborted, nothing left pending or running: {counts!r}"
    )
    past_types = _event_types(sfn, past_arn)
    assert "MapRunFailed" in past_types and "MapRunSucceeded" not in past_types, (
        f"the past-limit history must record MapRunFailed only, got {past_types!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
