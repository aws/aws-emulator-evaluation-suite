"""map-catch-states-taskfailed-takes-an-iteration-activity-failure."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "map-catch-states-taskfailed-takes-an-iteration-activity-failure"
GROUP = "error_handling"
SERVICES = ["stepfunctions"]

_WORKER_ERROR = "Order.Rejected"
_WORKER_CAUSE = "line item refused by the worker"


def _gone(undo, *missing_codes: str):
    """Run ``undo``; only the resource's own not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as err:
            if err.response["Error"]["Code"] not in missing_codes:
                raise

    return call


def _budget(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(5.0, min(cap_s, left - 30.0))


def _machine(activity_arn: str) -> str:
    return json.dumps(
        {
            "StartAt": "PerLine",
            "States": {
                "PerLine": {
                    "Type": "Map",
                    "ItemsPath": "$.lines",
                    "MaxConcurrency": 1,
                    "ItemProcessor": {
                        "ProcessorConfig": {"Mode": "INLINE"},
                        "StartAt": "Handle",
                        "States": {
                            "Handle": {
                                "Type": "Task",
                                "Resource": activity_arn,
                                "TimeoutSeconds": 120,
                                "End": True,
                            }
                        },
                    },
                    "ResultPath": "$.handled",
                    "Catch": [
                        {
                            "ErrorEquals": ["States.TaskFailed"],
                            "ResultPath": "$.fault",
                            "Next": "Compensate",
                        }
                    ],
                    "Next": "Settled",
                },
                "Settled": {"Type": "Pass", "End": True},
                "Compensate": {"Type": "Pass", "End": True},
            },
        }
    )


def _role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-sfn-mapcatch-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "states.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _create_machine(ctx, sfn, role_arn: str, definition: str) -> str:
    """CreateStateMachine, waiting out the new role's trust propagation (bounded attempts)."""
    name = ctx.unique_name("sim2real-sfn-mapcatch-")
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name,
                definition=definition,
                roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as err:
            if err.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2.0 * (attempt + 1), 10.0))
            continue
        ctx.on_cleanup(lambda a=arn: _drop_machine(sfn, a))
        return arn
    raise AssertionError("unreachable")


def _drop_machine(sfn, arn: str) -> None:
    """Delete the idle state machine; return once it reads DELETING or is gone, before its role."""
    sfn.delete_state_machine(stateMachineArn=arn)
    for _ in range(20):
        try:
            if sfn.describe_state_machine(stateMachineArn=arn)["status"] == "DELETING":
                return
        except ClientError as err:
            if err.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        time.sleep(1.0)
    raise AssertionError("state machine neither DELETING nor gone 20s after DeleteStateMachine")


def _launch(ctx, sfn, machine_arn: str, lines: list) -> str:
    arn = sfn.start_execution(stateMachineArn=machine_arn, input=json.dumps({"lines": lines}))[
        "executionArn"
    ]
    ctx.on_cleanup(_stop_if_running(sfn, arn))
    return arn


def _stop_if_running(sfn, arn: str):
    def stop() -> None:
        if sfn.describe_execution(executionArn=arn)["status"] == "RUNNING":
            sfn.stop_execution(executionArn=arn)

    return stop


def _work_one(worker, activity_arn: str) -> dict:
    """Take the next activity task: a line reading 'refuse' fails, any other line succeeds."""
    task = worker.get_activity_task(activityArn=activity_arn, workerName="line-worker")
    token = task.get("taskToken")
    assert token, f"no activity task was handed out for the Map iteration: {task!r}"
    line = json.loads(task["input"])
    if line == "refuse":
        worker.send_task_failure(taskToken=token, error=_WORKER_ERROR, cause=_WORKER_CAUSE)
    else:
        worker.send_task_success(taskToken=token, output=json.dumps({"line": line, "ok": True}))
    return line


def _finish(ctx, sfn, arn: str) -> dict:
    stop_at = time.monotonic() + _budget(ctx, 120.0)
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > stop_at:
            raise AssertionError(f"execution still RUNNING at its deadline: {desc['status']!r}")
        time.sleep(1.5)


def _history(sfn, arn: str) -> list:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=arn)
    return [ev for page in pages for ev in page["events"]]


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """An activity failure reported inside an inline Map iteration surfaces at the Map state,
    where a Catch naming States.TaskFailed takes it with the worker's error and cause.
    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
    """
    sfn = ctx.client("stepfunctions")
    worker = ctx.client("stepfunctions", config=Config(read_timeout=75))

    activity_arn = sfn.create_activity(
        name=ctx.unique_name("sim2real-sfn-lines-"), tags=[{"key": "sim2real", "value": CHECK}]
    )["activityArn"]
    ctx.on_cleanup(
        _gone(lambda: sfn.delete_activity(activityArn=activity_arn), "ActivityDoesNotExist")
    )
    role_arn = _role(ctx)
    machine_arn = _create_machine(ctx, sfn, role_arn, _machine(activity_arn))

    # Control: every iteration succeeds, so the Map exits normally to its Next state.
    ok_arn = _launch(ctx, sfn, machine_arn, ["keep"])
    assert _work_one(worker, activity_arn) == "keep"
    ok = _finish(ctx, sfn, ok_arn)
    assert ok["status"] == "SUCCEEDED", f"control execution ended {ok['status']!r}: {ok!r}"
    ok_out = json.loads(ok["output"])
    assert ok_out == {"lines": ["keep"], "handled": [{"line": "keep", "ok": True}]}, (
        f"control output was {ok_out!r}"
    )
    ok_names = [
        e["stateEnteredEventDetails"]["name"]
        for e in _history(sfn, ok_arn)
        if e["type"] == "PassStateEntered"
    ]
    assert ok_names == ["Settled"], f"control entered Pass states {ok_names!r}"

    # The iteration's activity fails: the Map's States.TaskFailed catcher routes to Compensate.
    bad_arn = _launch(ctx, sfn, machine_arn, ["refuse"])
    assert _work_one(worker, activity_arn) == "refuse"
    bad = _finish(ctx, sfn, bad_arn)
    assert bad["status"] == "SUCCEEDED", (
        f"the Map catcher did not take the iteration failure; execution ended {bad['status']!r}"
        f" with error {bad.get('error')!r}"
    )
    bad_out = json.loads(bad["output"])
    assert bad_out == {
        "lines": ["refuse"],
        "fault": {"Error": _WORKER_ERROR, "Cause": _WORKER_CAUSE},
    }, f"caught execution output was {bad_out!r}"

    events = _history(sfn, bad_arn)
    kinds = [e["type"] for e in events]
    assert "ActivityFailed" in kinds and "MapIterationFailed" in kinds, (
        f"history lacks the iteration's failure events: {kinds!r}"
    )
    entered = [
        e["stateEnteredEventDetails"]["name"] for e in events if e["type"] == "PassStateEntered"
    ]
    assert entered == ["Compensate"], f"caught execution entered Pass states {entered!r}"
    failed = [e["activityFailedEventDetails"] for e in events if e["type"] == "ActivityFailed"]
    assert failed == [{"error": _WORKER_ERROR, "cause": _WORKER_CAUSE}], (
        f"ActivityFailed details were {failed!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
