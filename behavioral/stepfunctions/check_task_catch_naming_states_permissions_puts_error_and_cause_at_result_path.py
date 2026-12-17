"""task-catch-naming-states-permissions-puts-error-and-cause-at-result-path."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "task-catch-naming-states-permissions-puts-error-and-cause-at-result-path"
GROUP = "error-handling"
SERVICES = ["stepfunctions"]

_DENIED = "States.Permissions"
_DENIED_CAUSE = "the clerk may not post to the closed ledger"
_OTHER = "Ledger.Locked"
_OTHER_CAUSE = "the ledger is held by a month-end close"
_LABEL = [{"key": "sim2real", "value": "catch-permissions"}]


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


def _budget(ctx, keep_s: float, least_s: float) -> float:
    """Seconds a wait may use: what the runner has left minus ``keep_s``, never under ``least_s``."""
    left = ctx.time_left()
    return max(least_s, (240.0 if left is None else left) - keep_s)


def _retire_machine(sfn, arn: str, wait_s: float) -> None:
    """Delete the state machine and poll until it no longer describes, so its role outlives it."""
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
            raise AssertionError(f"the state machine still described {wait_s:.0f} s after its delete")
        time.sleep(2)


def _stop_if_running(sfn, arn: str) -> None:
    if sfn.describe_execution(executionArn=arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=arn)


def _claim(ctx, worker, activity_arn: str) -> dict:
    """Long-poll the activity until it hands out a task."""
    stop_at = time.monotonic() + _budget(ctx, 60.0, 30.0)
    while True:
        task = worker.get_activity_task(activityArn=activity_arn, workerName="ledger-clerk")
        if task.get("taskToken"):
            return task
        if time.monotonic() > stop_at:
            raise AssertionError("the activity handed out no task while its execution ran")


def _settle(ctx, sfn, arn: str) -> dict:
    stop_at = time.monotonic() + _budget(ctx, 30.0, 20.0)
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > stop_at:
            raise AssertionError(f"the execution stayed RUNNING; last read {desc['status']!r}")
        time.sleep(1)


def _history(sfn, arn: str) -> list:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=arn)
    return [event for page in pages for event in page["events"]]


def _role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-catchperm-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": "catch-permissions"}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return arn


def _definition(activity_arn: str) -> dict:
    def route(word: str) -> dict:
        return {"Type": "Pass", "Result": word, "ResultPath": "$.route", "End": True}

    return {
        "StartAt": "PostEntry",
        "States": {
            "PostEntry": {
                "Type": "Task",
                "Resource": activity_arn,
                "TimeoutSeconds": 180,
                "Catch": [
                    {"ErrorEquals": ["States.Timeout"], "ResultPath": "$.lateness",
                     "Next": "LateRoute"},
                    {"ErrorEquals": [_DENIED], "ResultPath": "$.denial", "Next": "DeniedRoute"},
                ],
                "Next": "PostedRoute",
            },
            "LateRoute": route("late"),
            "DeniedRoute": route("denied"),
            "PostedRoute": route("posted"),
        },
    }


def _machine(ctx, sfn, role_arn: str, activity_arn: str) -> str:
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=ctx.unique_name("sim2real-catchperm-sm-"),
                definition=json.dumps(_definition(activity_arn)), roleArn=role_arn, tags=_LABEL,
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # A role made moments ago is not yet assumable by Step Functions.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda a=arn: _retire_machine(sfn, a, 40.0), "StateMachineDoesNotExist"))
    return arn


def _run_once(ctx, sfn, worker, machine: str, activity_arn: str, error: str, cause: str):
    ledger = ctx.unique_name("ledger-")
    arn = sfn.start_execution(stateMachineArn=machine,
                              input=json.dumps({"ledger": ledger}))["executionArn"]
    ctx.on_cleanup(_teardown(lambda a=arn: _stop_if_running(sfn, a), "ExecutionDoesNotExist"))
    task = _claim(ctx, worker, activity_arn)
    assert json.loads(task["input"]) == {"ledger": ledger}, (
        f"the activity task carried input {task['input']!r}, expected the execution input"
    )
    worker.send_task_failure(taskToken=task["taskToken"], error=error, cause=cause)
    return ledger, arn, _settle(ctx, sfn, arn)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Task failing with States.Permissions passes a States.Timeout catcher and is taken by the
    catcher naming it, which adds Error and Cause at its ResultPath; another error name is not taken.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
    """
    sfn = ctx.client("stepfunctions")
    worker = ctx.client("stepfunctions", config=Config(read_timeout=75))
    iam = ctx.client("iam")

    role_arn = _role(ctx, iam)
    activity_arn = sfn.create_activity(name=ctx.unique_name("sim2real-catchperm-act-"),
                                       tags=_LABEL)["activityArn"]
    ctx.on_cleanup(_teardown(lambda: sfn.delete_activity(activityArn=activity_arn),
                             "ActivityDoesNotExist"))
    machine = _machine(ctx, sfn, role_arn, activity_arn)

    ledger, arn, desc = _run_once(ctx, sfn, worker, machine, activity_arn, _DENIED, _DENIED_CAUSE)
    assert desc["status"] == "SUCCEEDED", (
        f"a caught {_DENIED} should end the execution SUCCEEDED; got {desc['status']!r} "
        f"with error {desc.get('error')!r}"
    )
    expected = {"ledger": ledger, "denial": {"Error": _DENIED, "Cause": _DENIED_CAUSE},
                "route": "denied"}
    assert json.loads(desc["output"]) == expected, (
        f"the execution output was {desc.get('output')!r}, expected {expected!r}"
    )
    events = _history(sfn, arn)
    failures = [e["activityFailedEventDetails"] for e in events if e["type"] == "ActivityFailed"]
    assert failures == [{"error": _DENIED, "cause": _DENIED_CAUSE}], (
        f"ActivityFailed events were {failures!r}"
    )
    entered = [e["stateEnteredEventDetails"]["name"] for e in events
               if e["type"] == "PassStateEntered"]
    assert entered == ["DeniedRoute"], f"the catch routed through {entered!r}, expected DeniedRoute"

    # The legal neighbour: a worker error of another name matches neither catcher.
    _, _, other = _run_once(ctx, sfn, worker, machine, activity_arn, _OTHER, _OTHER_CAUSE)
    assert other["status"] == "FAILED", (
        f"an error no catcher names should fail the execution; got {other['status']!r}"
    )
    got = (other.get("error"), other.get("cause"))
    assert got == (_OTHER, _OTHER_CAUSE), f"the failed execution reported {got!r}"

    # Deleting the state machine makes it unreadable; its role is removed only after that.
    _retire_machine(sfn, machine, _budget(ctx, 20.0, 30.0))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
