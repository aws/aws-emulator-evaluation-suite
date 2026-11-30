"""map-sibling-failure-aborts-the-iteration-holding-an-activity-task."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "map-sibling-failure-aborts-the-iteration-holding-an-activity-task"
GROUP = "map-errors"
SERVICES = ["stepfunctions"]

_MAP = "Fanout"
_ERROR = "Shipment.Lost"
_CAUSE = "carrier reported the parcel missing"


def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _execution_role(ctx) -> str:
    """A role Step Functions may assume; activity tasks need no execution-role permissions."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-sfn-mapabort-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _activity(ctx, sfn, label: str) -> str:
    arn = sfn.create_activity(name=ctx.unique_name(f"sim2real-sfn-{label}-"),
                              tags=[{"key": "sim2real", "value": CHECK}])["activityArn"]
    ctx.on_cleanup(_teardown(lambda: sfn.delete_activity(activityArn=arn),
                             "ActivityDoesNotExist"))
    return arn


def _create_machine(ctx, sfn, definition: dict, role_arn: str) -> str:
    """Create the state machine, retrying only while the new role is not yet assumable."""
    name = ctx.unique_name("sim2real-sfn-mapabort-")
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: sfn.delete_state_machine(stateMachineArn=arn),
                             "StateMachineDoesNotExist"))
    return arn


def _start(ctx, sfn, machine_arn: str, payload: dict) -> str:
    exec_arn = sfn.start_execution(stateMachineArn=machine_arn,
                                   input=json.dumps(payload))["executionArn"]

    def stop_if_running():
        if sfn.describe_execution(executionArn=exec_arn)["status"] == "RUNNING":
            sfn.stop_execution(executionArn=exec_arn)

    ctx.on_cleanup(_teardown(stop_if_running, "ExecutionDoesNotExist"))
    return exec_arn


def _claim(ctx, worker, activity_arn: str) -> dict:
    """Long-poll the activity until it hands this worker a task; at most three polls."""
    for _ in range(3):
        task = worker.get_activity_task(activityArn=activity_arn,
                                        workerName=ctx.unique_name("sim2real-worker-"))
        if task.get("taskToken"):
            return task
    raise AssertionError("the activity handed out no task across three long polls")


def _finish(ctx, sfn, exec_arn: str) -> tuple[dict, list]:
    """Poll the execution to a terminal status; return it with its full history."""
    deadline = time.monotonic() + min(120.0, ctx.time_left() - 30)
    while True:
        described = sfn.describe_execution(executionArn=exec_arn)
        if described["status"] != "RUNNING":
            break
        assert time.monotonic() < deadline, f"execution still RUNNING: {described!r}"
        time.sleep(1)
    events = []
    for page in sfn.get_paginator("get_execution_history").paginate(executionArn=exec_arn):
        events.extend(page["events"])
    return described, events


def _indexes(events: list, kind: str) -> list:
    key = kind[0].lower() + kind[1:] + "EventDetails"
    return sorted(e[key]["index"] for e in events if e["type"] == kind)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """When one inline Map iteration fails while a sibling holds a claimed activity task, the
    sibling is reported MapIterationAborted at its index and its task is aborted, not completed."""
    sfn = ctx.client("stepfunctions")
    worker = ctx.client("stepfunctions", config=Config(read_timeout=75))
    role_arn = _execution_role(ctx)
    hold = _activity(ctx, sfn, "hold")
    trip = _activity(ctx, sfn, "trip")
    definition = {
        "TimeoutSeconds": 240,
        "StartAt": _MAP,
        "States": {
            _MAP: {
                "Type": "Map", "ItemsPath": "$.parcels",
                "Iterator": {
                    "StartAt": "Route",
                    "States": {
                        "Route": {"Type": "Choice", "Default": "Track", "Choices": [
                            {"Variable": "$.lane", "StringEquals": "trip", "Next": "Deliver"}]},
                        "Track": {"Type": "Task", "Resource": hold, "TimeoutSeconds": 180,
                                  "End": True},
                        "Deliver": {"Type": "Task", "Resource": trip, "TimeoutSeconds": 180,
                                    "End": True},
                    },
                },
                "Catch": [{"ErrorEquals": [_ERROR], "ResultPath": "$.failure",
                           "Next": "Recover"}],
                "End": True,
            },
            "Recover": {"Type": "Pass", "End": True},
        },
    }
    machine = _create_machine(ctx, sfn, definition, role_arn)
    parcels = [{"lane": "hold"}, {"lane": "trip"}]

    # Twin control: both workers reply with success, so both iterations succeed.
    control = _start(ctx, sfn, machine, {"parcels": parcels})
    held = _claim(ctx, worker, hold)
    tripped = _claim(ctx, worker, trip)
    sfn.send_task_success(taskToken=held["taskToken"], output=json.dumps({"held": True}))
    sfn.send_task_success(taskToken=tripped["taskToken"], output=json.dumps({"tripped": True}))
    done, control_events = _finish(ctx, sfn, control)
    assert done["status"] == "SUCCEEDED", f"control execution ended {done!r}"
    assert json.loads(done["output"]) == [{"held": True}, {"tripped": True}], (
        f"control Map output was {done['output']!r}"
    )
    assert _indexes(control_events, "MapIterationSucceeded") == [0, 1], (
        f"control history types: {[e['type'] for e in control_events]!r}"
    )
    assert _indexes(control_events, "MapIterationAborted") == [], (
        f"a control iteration was aborted: {[e['type'] for e in control_events]!r}"
    )

    # Subject: iteration 0's task is claimed and held; iteration 1's worker reports a failure.
    subject = _start(ctx, sfn, machine, {"parcels": parcels})
    held = _claim(ctx, worker, hold)
    tripped = _claim(ctx, worker, trip)
    sfn.send_task_failure(taskToken=tripped["taskToken"], error=_ERROR, cause=_CAUSE)
    final, events = _finish(ctx, sfn, subject)
    types = [e["type"] for e in events]
    assert final["status"] == "SUCCEEDED", (
        f"the caught Map failure should let the execution succeed, got {final['status']!r} "
        f"error={final.get('error')!r} cause={final.get('cause')!r}"
    )
    assert json.loads(final["output"]) == {
        "parcels": parcels, "failure": {"Error": _ERROR, "Cause": _CAUSE},
    }, f"the Catch output was {final['output']!r}"

    aborted = [e for e in events if e["type"] == "MapIterationAborted"]
    assert len(aborted) == 1, f"expected one MapIterationAborted event, history types: {types!r}"
    assert aborted[0]["mapIterationAbortedEventDetails"] == {"name": _MAP, "index": 0}, (
        f"MapIterationAborted details were {aborted[0]['mapIterationAbortedEventDetails']!r}"
    )
    assert _indexes(events, "MapIterationFailed") == [1], (
        f"the failing parcel's iteration must be reported failed at index 1: {types!r}"
    )
    assert _indexes(events, "MapIterationSucceeded") == [], (
        f"no iteration may succeed once a sibling failed: {types!r}"
    )
    # Both Task states are closed by the Map's failure: neither exits, each is aborted once.
    assert types.count("TaskStateAborted") == 2 and "TaskStateExited" not in types, (
        f"each open Task state must be aborted once and none exit: {types!r}"
    )
    assert types.count("ActivityStarted") == 2 and "ActivitySucceeded" not in types, (
        f"both tasks were claimed and neither completed; history types: {types!r}"
    )
    assert "MapStateFailed" in types and "MapStateSucceeded" not in types, (
        f"the Map state must be reported failed: {types!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
