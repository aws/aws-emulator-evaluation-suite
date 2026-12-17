"""parallel-catch-states-permissions-takes-a-branch-worker-failure."""
from __future__ import annotations

import json
import re
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "parallel-catch-states-permissions-takes-a-branch-worker-failure"
GROUP = "error-handling"
SERVICES = ["stepfunctions"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
_DENIED_CAUSE = "the ledger refused the posting credentials"
_OTHER_ERROR = "Ledger.Locked"
_OTHER_CAUSE = "the ledger period is closed"
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _states_arn(ctx, kind: str, tail: str) -> str:
    """The full-match pattern of a Step Functions ARN of ``kind`` in this account and Region."""
    return (rf"arn:[^:]+:states:{re.escape(ctx.region)}:{re.escape(ctx.account)}:"
            rf"{kind}:{tail}")


def _token(task: dict) -> str:
    """The task token, checked to be a string within the model's 1 to 2048 characters."""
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


def _deadline(ctx, wanted: float) -> float:
    left = ctx.time_left()
    span = wanted if left is None else max(5.0, min(wanted, left - 30.0))
    return time.monotonic() + span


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
        "StartAt": "Fanout",
        "States": {
            "Fanout": {
                "Type": "Parallel",
                "Branches": [
                    {"StartAt": "Post", "States": {
                        "Post": {"Type": "Task", "Resource": activity_arn,
                                 "TimeoutSeconds": 240, "End": True}}},
                    {"StartAt": "Stamp", "States": {
                        "Stamp": {"Type": "Pass", "Result": "stamped", "End": True}}},
                ],
                "ResultPath": "$.branches",
                "Catch": [
                    {"ErrorEquals": ["States.Timeout"], "ResultPath": "$.late",
                     "Next": "LateRoute"},
                    {"ErrorEquals": ["States.Permissions"], "ResultPath": "$.denied",
                     "Next": "DeniedRoute"},
                    {"ErrorEquals": ["States.ALL"], "ResultPath": "$.other",
                     "Next": "OtherRoute"},
                ],
                "Next": "Posted",
            },
            "Posted": {"Type": "Pass", "End": True},
            "LateRoute": {"Type": "Pass", "Result": "late", "ResultPath": "$.route",
                          "End": True},
            "DeniedRoute": {"Type": "Pass", "Result": "denied", "ResultPath": "$.route",
                            "End": True},
            "OtherRoute": {"Type": "Pass", "Result": "other", "ResultPath": "$.route",
                           "End": True},
        },
    })


def _create_machine(sfn, name: str, definition: str, role_arn: str) -> str:
    """CreateStateMachine, retried with backoff while the new role is not yet assumable."""
    delay = 2.0
    for attempt in range(10):
        try:
            return sfn.create_state_machine(
                name=name, definition=definition, roleArn=role_arn, type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)
    raise AssertionError("unreachable")


def _claim(worker, activity_arn: str) -> dict:
    """Long-poll the activity until it hands out a task."""
    for _ in range(4):
        task = worker.get_activity_task(activityArn=activity_arn, workerName="ledger-worker")
        if task.get("taskToken"):
            return task
    raise AssertionError("no activity task was handed out after four long polls")


def _finish(ctx, sfn, execution_arn: str) -> dict:
    stop = _deadline(ctx, 120.0)
    while True:
        desc = sfn.describe_execution(executionArn=execution_arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > stop:
            raise AssertionError(f"execution still RUNNING at the deadline: {desc['status']!r}")
        time.sleep(1)


def _history(sfn, execution_arn: str) -> list:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=execution_arn)
    return [e for page in pages for e in page["events"]]


def _entered(events: list) -> list:
    return [e["stateEnteredEventDetails"]["name"] for e in events
            if e["type"].endswith("StateEntered")]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A worker failing a Parallel branch's task with States.Permissions fails the branch and is
    taken by the Parallel catcher naming it, ahead of States.ALL, with Error and Cause at ResultPath.
    """
    sfn = ctx.client("stepfunctions")
    worker = ctx.client("stepfunctions", config=Config(read_timeout=75))
    iam = ctx.client("iam")

    role = ctx.unique_name("sim2real-sfn-perm-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_guarded(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[^:]+:iam::{re.escape(ctx.account)}:role/{re.escape(role)}",
                        role_arn), "CreateRole did not return the role ARN of the sent name"

    activity = ctx.unique_name("sim2real-sfn-perm-act-")
    activity_arn = sfn.create_activity(
        name=activity, tags=[{"key": "sim2real", "value": CHECK}],
    )["activityArn"]
    ctx.on_cleanup(_guarded(lambda: sfn.delete_activity(activityArn=activity_arn),
                            "ActivityDoesNotExist"))
    assert re.fullmatch(_states_arn(ctx, "activity", re.escape(activity)), activity_arn), (
        "CreateActivity did not return the activity ARN of the sent name"
    )

    machine = ctx.unique_name("sim2real-sfn-perm-sm-")
    machine_arn = _create_machine(sfn, machine, _definition(activity_arn), role_arn)
    ctx.on_cleanup(_guarded(lambda: _remove_machine(sfn, machine_arn),
                            "StateMachineDoesNotExist"))
    assert re.fullmatch(_states_arn(ctx, "stateMachine", re.escape(machine)), machine_arn), (
        "CreateStateMachine did not return the state machine ARN of the sent name"
    )
    execution_form = _states_arn(ctx, "execution", rf"{re.escape(machine)}:{_UUID}")

    # Control: the worker succeeds, so both branch results reach the Parallel's ResultPath.
    ok_input = {"entry": "ok-1"}
    ok_arn = sfn.start_execution(stateMachineArn=machine_arn, input=json.dumps(ok_input))[
        "executionArn"]
    assert re.fullmatch(execution_form, ok_arn), "StartExecution returned a malformed ARN"
    task = _claim(worker, activity_arn)
    assert json.loads(task["input"]) == ok_input, f"branch task received {task['input']!r}"
    sfn.send_task_success(taskToken=_token(task), output=json.dumps({"posted": "ok-1"}))
    ok = _finish(ctx, sfn, ok_arn)
    assert ok["status"] == "SUCCEEDED", f"control execution ended {ok['status']!r}"
    ok_out = json.loads(ok["output"])
    assert ok_out == {"entry": "ok-1", "branches": [{"posted": "ok-1"}, "stamped"]}, (
        f"control output was {ok_out!r}"
    )

    # The branch worker reports States.Permissions: the second catcher takes it.
    denied_input = {"entry": "perm-2"}
    denied_arn = sfn.start_execution(stateMachineArn=machine_arn,
                                     input=json.dumps(denied_input))["executionArn"]
    assert re.fullmatch(execution_form, denied_arn), "StartExecution returned a malformed ARN"
    task = _claim(worker, activity_arn)
    assert json.loads(task["input"]) == denied_input, f"branch task received {task['input']!r}"
    sfn.send_task_failure(taskToken=_token(task), error="States.Permissions",
                          cause=_DENIED_CAUSE)
    denied = _finish(ctx, sfn, denied_arn)
    assert denied["status"] == "SUCCEEDED", (
        f"a caught branch failure must not fail the execution; it ended {denied['status']!r} "
        f"with error {denied.get('error')!r}"
    )
    denied_out = json.loads(denied["output"])
    assert denied_out == {
        "entry": "perm-2", "route": "denied",
        "denied": {"Error": "States.Permissions", "Cause": _DENIED_CAUSE},
    }, f"caught output was {denied_out!r}"
    events = _history(sfn, denied_arn)
    kinds = [e["type"] for e in events]
    failures = [(e["activityFailedEventDetails"].get("error"),
                 e["activityFailedEventDetails"].get("cause"))
                for e in events if e["type"] == "ActivityFailed"]
    assert failures == [("States.Permissions", _DENIED_CAUSE)], (
        f"ActivityFailed events were {failures!r}"
    )
    assert "ParallelStateFailed" in kinds, f"the Parallel state did not fail; history {kinds!r}"
    routes = [n for n in _entered(events) if n.endswith("Route") or n == "Posted"]
    assert routes == ["DeniedRoute"], f"the caught execution entered {routes!r}"

    # Legal neighbour: any other worker error skips the States.Permissions catcher.
    other_input = {"entry": "lock-3"}
    other_arn = sfn.start_execution(stateMachineArn=machine_arn,
                                    input=json.dumps(other_input))["executionArn"]
    assert re.fullmatch(execution_form, other_arn), "StartExecution returned a malformed ARN"
    task = _claim(worker, activity_arn)
    assert json.loads(task["input"]) == other_input, f"branch task received {task['input']!r}"
    sfn.send_task_failure(taskToken=_token(task), error=_OTHER_ERROR, cause=_OTHER_CAUSE)
    other = _finish(ctx, sfn, other_arn)
    assert other["status"] == "SUCCEEDED", f"neighbour execution ended {other['status']!r}"
    other_out = json.loads(other["output"])
    assert other_out == {
        "entry": "lock-3", "route": "other",
        "other": {"Error": _OTHER_ERROR, "Cause": _OTHER_CAUSE},
    }, f"neighbour output was {other_out!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
