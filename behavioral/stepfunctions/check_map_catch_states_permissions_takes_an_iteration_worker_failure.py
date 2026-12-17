"""map-catch-states-permissions-takes-an-iteration-worker-failure."""
from __future__ import annotations

import json
import re
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "map-catch-states-permissions-takes-an-iteration-worker-failure"
GROUP = "error-handling"
SERVICES = ["stepfunctions"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
_CAUSE = "the shipping label printer rejected the operator badge"
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _arn_form(ctx, resource: str, tail: str) -> str:
    """Full-match pattern for a Step Functions ``resource`` ARN in this account and Region."""
    return (rf"arn:[^:]+:states:{re.escape(ctx.region)}:{re.escape(ctx.account)}:"
            rf"{resource}:{tail}")


def _checked_token(task: dict) -> str:
    """Return the task token after checking it is a string of 1 to 2048 characters."""
    token = task["taskToken"]
    assert isinstance(token, str) and 1 <= len(token) <= 2048, (
        f"task token is a {type(token).__name__} of length {len(token) if token else 0}"
    )
    return token


def _guarded(undo, *gone_codes: str):
    """Cleanup that treats only the resource's own not-found codes as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _remove_machine(sfn, arn: str) -> None:
    """Delete the idle machine and wait until it reads DELETING or is gone, before its role goes."""
    sfn.delete_state_machine(stateMachineArn=arn)
    stop = time.monotonic() + 30
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn).get("status")
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if status == "DELETING":
            return
        if time.monotonic() > stop:
            raise AssertionError(f"state machine still reads {status!r} 30s after its delete")
        time.sleep(2)


def _definition(activity_arn: str) -> str:
    return json.dumps({
        "StartAt": "Labels",
        "States": {
            "Labels": {
                "Type": "Map",
                "ItemsPath": "$.parcels",
                "MaxConcurrency": 1,
                "ItemProcessor": {
                    "ProcessorConfig": {"Mode": "INLINE"},
                    "StartAt": "Print",
                    "States": {"Print": {"Type": "Task", "Resource": activity_arn,
                                         "TimeoutSeconds": 240, "End": True}},
                },
                "ResultPath": "$.printed",
                "Catch": [
                    {"ErrorEquals": ["States.Permissions"], "ResultPath": "$.badge",
                     "Next": "Escalate"},
                    {"ErrorEquals": ["States.ALL"], "ResultPath": "$.other", "Next": "Park"},
                ],
                "Next": "Shipped",
            },
            "Shipped": {"Type": "Pass", "End": True},
            "Escalate": {"Type": "Pass", "Result": "escalated", "ResultPath": "$.route",
                         "End": True},
            "Park": {"Type": "Pass", "Result": "parked", "ResultPath": "$.route", "End": True},
        },
    })


def _new_machine(sfn, name: str, definition: str, role_arn: str) -> str:
    """CreateStateMachine, retried with backoff until the new role can be assumed."""
    wait = 2.0
    for attempt in range(10):
        try:
            return sfn.create_state_machine(
                name=name, definition=definition, roleArn=role_arn, type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
        time.sleep(wait)
        wait = min(wait * 1.5, 10.0)
    raise AssertionError("unreachable")


def _next_task(worker, activity_arn: str) -> dict:
    """Long-poll the activity until it hands out a task."""
    for _ in range(4):
        task = worker.get_activity_task(activityArn=activity_arn, workerName="label-worker")
        if task.get("taskToken"):
            return task
    raise AssertionError("no activity task was handed out after four long polls")


def _ended(ctx, sfn, execution_arn: str) -> dict:
    left = ctx.time_left()
    stop = time.monotonic() + (120.0 if left is None else max(5.0, min(120.0, left - 30.0)))
    while True:
        desc = sfn.describe_execution(executionArn=execution_arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > stop:
            raise AssertionError(f"execution still {desc['status']!r} at the deadline")
        time.sleep(1)


def _events(sfn, execution_arn: str) -> list:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=execution_arn)
    return [e for page in pages for e in page["events"]]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A worker failing an inline Map iteration's task with States.Permissions fails the Map, whose
    catcher naming States.Permissions takes it ahead of States.ALL, with Error and Cause at ResultPath.
    """
    sfn = ctx.client("stepfunctions")
    worker = ctx.client("stepfunctions", config=Config(read_timeout=75))
    iam = ctx.client("iam")

    role = ctx.unique_name("sim2real-sfn-mapperm-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_guarded(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[^:]+:iam::{re.escape(ctx.account)}:role/{re.escape(role)}",
                        role_arn), "CreateRole did not return the role ARN of the sent name"

    activity = ctx.unique_name("sim2real-sfn-mapperm-act-")
    activity_arn = sfn.create_activity(
        name=activity, tags=[{"key": "sim2real", "value": CHECK}],
    )["activityArn"]
    ctx.on_cleanup(_guarded(lambda: sfn.delete_activity(activityArn=activity_arn),
                            "ActivityDoesNotExist"))
    assert re.fullmatch(_arn_form(ctx, "activity", re.escape(activity)), activity_arn), (
        "CreateActivity did not return the activity ARN of the sent name"
    )

    machine = ctx.unique_name("sim2real-sfn-mapperm-sm-")
    machine_arn = _new_machine(sfn, machine, _definition(activity_arn), role_arn)
    ctx.on_cleanup(_guarded(lambda: _remove_machine(sfn, machine_arn),
                            "StateMachineDoesNotExist"))
    assert re.fullmatch(_arn_form(ctx, "stateMachine", re.escape(machine)), machine_arn), (
        "CreateStateMachine did not return the state machine ARN of the sent name"
    )
    execution_form = _arn_form(ctx, "execution", rf"{re.escape(machine)}:{_UUID}")

    # Control: the iteration's worker succeeds and the Map collects its result.
    ok_arn = sfn.start_execution(stateMachineArn=machine_arn,
                                 input=json.dumps({"parcels": [{"id": "p-1"}]}))["executionArn"]
    assert re.fullmatch(execution_form, ok_arn), "StartExecution returned a malformed ARN"
    task = _next_task(worker, activity_arn)
    assert json.loads(task["input"]) == {"id": "p-1"}, f"iteration received {task['input']!r}"
    sfn.send_task_success(taskToken=_checked_token(task), output=json.dumps({"label": "p-1"}))
    ok = _ended(ctx, sfn, ok_arn)
    assert ok["status"] == "SUCCEEDED", f"control execution ended {ok['status']!r}"
    ok_out = json.loads(ok["output"])
    assert ok_out == {"parcels": [{"id": "p-1"}], "printed": [{"label": "p-1"}]}, (
        f"control output was {ok_out!r}"
    )

    # The iteration's worker reports States.Permissions: the Map's first catcher takes it.
    bad_arn = sfn.start_execution(stateMachineArn=machine_arn,
                                  input=json.dumps({"parcels": [{"id": "p-2"}]}))["executionArn"]
    assert re.fullmatch(execution_form, bad_arn), "StartExecution returned a malformed ARN"
    task = _next_task(worker, activity_arn)
    assert json.loads(task["input"]) == {"id": "p-2"}, f"iteration received {task['input']!r}"
    sfn.send_task_failure(taskToken=_checked_token(task), error="States.Permissions", cause=_CAUSE)
    bad = _ended(ctx, sfn, bad_arn)
    assert bad["status"] == "SUCCEEDED", (
        f"a caught iteration failure must not fail the execution; it ended {bad['status']!r} "
        f"with error {bad.get('error')!r}"
    )
    bad_out = json.loads(bad["output"])
    assert bad_out == {
        "parcels": [{"id": "p-2"}], "route": "escalated",
        "badge": {"Error": "States.Permissions", "Cause": _CAUSE},
    }, f"caught output was {bad_out!r}"

    events = _events(sfn, bad_arn)
    kinds = [e["type"] for e in events]
    assert "MapIterationFailed" in kinds and "MapStateFailed" in kinds, (
        f"the iteration failure did not fail the Map; history {kinds!r}"
    )
    failed = [(e["activityFailedEventDetails"].get("error"),
               e["activityFailedEventDetails"].get("cause"))
              for e in events if e["type"] == "ActivityFailed"]
    assert failed == [("States.Permissions", _CAUSE)], f"ActivityFailed events were {failed!r}"
    after_map = [e["stateEnteredEventDetails"]["name"] for e in events
                 if e["type"] == "PassStateEntered"]
    assert after_map == ["Escalate"], f"the caught execution entered Pass states {after_map!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
