"""map-catch-naming-states-permissions-takes-an-iteration-denial."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "map-catch-naming-states-permissions-takes-an-iteration-denial"
GROUP = "error-handling"
SERVICES = ["stepfunctions"]

_DENIED = "States.Permissions"
_CAUSE = "this account's statement may not be exported by the batch clerk"
_LABEL = [{"key": "sim2real", "value": "map-catch-permissions"}]


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_s(ctx, spare_s: float, least_s: float) -> float:
    """A wait bound: the check's remaining time minus ``spare_s``, at least ``least_s``."""
    left = ctx.time_left()
    return max(least_s, (240.0 if left is None else left) - spare_s)


def _remove_machine(sfn, arn: str, wait_s: float) -> None:
    """Delete the state machine, then poll until it is gone so the role is removed after it."""
    sfn.delete_state_machine(stateMachineArn=arn)
    stop_at = time.monotonic() + wait_s
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > stop_at:
            raise AssertionError("the deleted state machine was still described")
        time.sleep(2)


def _halt(sfn, arn: str) -> None:
    if sfn.describe_execution(executionArn=arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=arn)


def _next_task(ctx, worker, activity_arn: str) -> dict:
    stop_at = time.monotonic() + _wait_s(ctx, 60.0, 30.0)
    while True:
        task = worker.get_activity_task(activityArn=activity_arn, workerName="statement-export")
        if task.get("taskToken"):
            return task
        if time.monotonic() > stop_at:
            raise AssertionError("no Map iteration task was handed to the worker")


def _terminal(ctx, sfn, arn: str) -> dict:
    stop_at = time.monotonic() + _wait_s(ctx, 30.0, 20.0)
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > stop_at:
            raise AssertionError("the execution never left RUNNING")
        time.sleep(1)


def _events(sfn, arn: str) -> list:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=arn)
    return [event for page in pages for event in page["events"]]


def _role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-mapperm-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": "map-catch-permissions"}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return arn


def _definition(activity_arn: str) -> dict:
    return {
        "StartAt": "ExportEach",
        "States": {
            "ExportEach": {
                "Type": "Map",
                "ItemsPath": "$.accounts",
                "MaxConcurrency": 1,
                "ItemProcessor": {
                    "ProcessorConfig": {"Mode": "INLINE"},
                    "StartAt": "Export",
                    "States": {
                        "Export": {"Type": "Task", "Resource": activity_arn,
                                   "TimeoutSeconds": 180, "End": True},
                    },
                },
                "ResultPath": "$.exports",
                "Catch": [{"ErrorEquals": [_DENIED], "ResultPath": "$.denial",
                           "Next": "Withheld"}],
                "Next": "Exported",
            },
            "Withheld": {"Type": "Pass", "Result": "withheld", "ResultPath": "$.route",
                         "End": True},
            "Exported": {"Type": "Pass", "Result": "exported", "ResultPath": "$.route",
                         "End": True},
        },
    }


def _machine(ctx, sfn, role_arn: str, activity_arn: str) -> str:
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=ctx.unique_name("sim2real-mapperm-sm-"),
                definition=json.dumps(_definition(activity_arn)), roleArn=role_arn, tags=_LABEL,
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # Step Functions cannot assume a just-created role until it propagates.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda a=arn: _remove_machine(sfn, a, 40.0), "StateMachineDoesNotExist"))
    return arn


def _start(ctx, sfn, machine: str, account: str) -> str:
    arn = sfn.start_execution(stateMachineArn=machine,
                              input=json.dumps({"accounts": [account]}))["executionArn"]
    ctx.on_cleanup(_teardown(lambda a=arn: _halt(sfn, a), "ExecutionDoesNotExist"))
    return arn


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """States.Permissions raised by a Task inside an inline Map iteration fails the Map, whose Catch
    naming it adds the error and cause at its ResultPath; the same Map exports when nothing fails.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/state-map-inline.html
    """
    sfn = ctx.client("stepfunctions")
    worker = ctx.client("stepfunctions", config=Config(read_timeout=75))
    iam = ctx.client("iam")

    role_arn = _role(ctx, iam)
    activity_arn = sfn.create_activity(name=ctx.unique_name("sim2real-mapperm-act-"),
                                       tags=_LABEL)["activityArn"]
    ctx.on_cleanup(_teardown(lambda: sfn.delete_activity(activityArn=activity_arn),
                             "ActivityDoesNotExist"))
    machine = _machine(ctx, sfn, role_arn, activity_arn)

    # The positive control: the iteration's result reaches the Map's ResultPath.
    open_acct = ctx.unique_name("acct-")
    ok_arn = _start(ctx, sfn, machine, open_acct)
    task = _next_task(ctx, worker, activity_arn)
    assert json.loads(task["input"]) == open_acct, (
        f"the iteration task carried {task['input']!r}, expected the Map item"
    )
    worker.send_task_success(taskToken=task["taskToken"], output=json.dumps({"sent": open_acct}))
    ok = _terminal(ctx, sfn, ok_arn)
    assert ok["status"] == "SUCCEEDED", f"the exporting run ended {ok['status']!r}"
    want_ok = {"accounts": [open_acct], "exports": [{"sent": open_acct}], "route": "exported"}
    assert json.loads(ok["output"]) == want_ok, f"output {ok.get('output')!r}, expected {want_ok!r}"

    locked = ctx.unique_name("acct-")
    arn = _start(ctx, sfn, machine, locked)
    task = _next_task(ctx, worker, activity_arn)
    assert json.loads(task["input"]) == locked, (
        f"the iteration task carried {task['input']!r}, expected the Map item"
    )
    worker.send_task_failure(taskToken=task["taskToken"], error=_DENIED, cause=_CAUSE)
    desc = _terminal(ctx, sfn, arn)
    assert desc["status"] == "SUCCEEDED", (
        f"the Map's catcher should take {_DENIED}; the execution ended {desc['status']!r} "
        f"with {desc.get('error')!r}"
    )
    want = {"accounts": [locked], "denial": {"Error": _DENIED, "Cause": _CAUSE},
            "route": "withheld"}
    assert json.loads(desc["output"]) == want, (
        f"the execution output was {desc.get('output')!r}, expected {want!r}"
    )
    events = _events(sfn, arn)
    kinds = [e["type"] for e in events]
    assert kinds.count("MapIterationFailed") == 1 and "MapIterationSucceeded" not in kinds, (
        f"expected one failed iteration and none succeeded; history types {sorted(set(kinds))!r}"
    )
    failed = [e["activityFailedEventDetails"] for e in events if e["type"] == "ActivityFailed"]
    assert failed == [{"error": _DENIED, "cause": _CAUSE}], f"ActivityFailed events {failed!r}"

    # Deleting the state machine makes it unreadable; its role is removed only after that.
    _remove_machine(sfn, machine, _wait_s(ctx, 20.0, 30.0))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
