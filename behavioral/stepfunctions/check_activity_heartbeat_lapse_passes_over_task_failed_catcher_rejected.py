"""activity-heartbeat-lapse-passes-over-task-failed-catcher-rejected."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "activity-heartbeat-lapse-passes-over-task-failed-catcher-rejected"
GROUP = "error_handling"
SERVICES = ["stepfunctions"]

_WORKER_ERROR = "Ledger.Rejected"
_WORKER_CAUSE = "ledger is closed for the day"
_FINISHED = {"SUCCEEDED", "FAILED", "TIMED_OUT", "ABORTED"}


def _definition(activity_arn: str) -> str:
    return json.dumps({
        "StartAt": "Post",
        "States": {
            "Post": {
                "Type": "Task",
                "Resource": activity_arn,
                "HeartbeatSeconds": 3,
                "TimeoutSeconds": 90,
                "Catch": [
                    {"ErrorEquals": ["States.TaskFailed"], "ResultPath": "$.fault",
                     "Next": "ViaTaskFailed"},
                    {"ErrorEquals": ["States.HeartbeatTimeout"], "ResultPath": "$.fault",
                     "Next": "ViaHeartbeat"},
                ],
                "Next": "Posted",
            },
            "ViaTaskFailed": {"Type": "Pass", "End": True, "Parameters": {
                "route": "task-failed", "ticket.$": "$.ticket", "fault.$": "$.fault"}},
            "ViaHeartbeat": {"Type": "Pass", "End": True, "Parameters": {
                "route": "heartbeat", "ticket.$": "$.ticket", "fault.$": "$.fault"}},
            "Posted": {"Type": "Pass", "End": True},
        },
    })


def _gone_ok(undo, *missing: str):
    """Run ``undo``; only the resource's own not-found codes count as already deleted."""
    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise
    return go


def _cap(ctx, seconds: float) -> float:
    left = ctx.time_left()
    return seconds if left is None else max(10.0, min(seconds, left - 30.0))


def _refusal(fn) -> tuple:
    """(code, message) of the error ``fn`` raises; a success raises naming what came back."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {got!r}")


def _exec_role(ctx) -> str:
    """A role Step Functions may assume; an activity Task needs no permissions."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-sfn-hbtf-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"Service": "states.amazonaws.com"}}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _remove_machine(sfn, arn: str) -> None:
    """Delete the idle machine and read until it is DELETING or gone."""
    sfn.delete_state_machine(stateMachineArn=arn)
    for _ in range(60):
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if status == "DELETING":
            return
        time.sleep(2.0)
    raise AssertionError(f"state machine still {status!r} after DeleteStateMachine")


def _new_machine(ctx, sfn, role_arn: str, definition: str) -> str:
    """CreateStateMachine, waiting out only the new role's propagation (at most 10 tries)."""
    name = ctx.unique_name("sim2real-sfn-hbtf-")
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=definition, roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}])["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2.0 * (attempt + 1), 10.0))
            continue
        ctx.on_cleanup(lambda a=arn: _remove_machine(sfn, a))
        return arn
    raise AssertionError("unreachable")


def _launch(ctx, sfn, machine: str, ticket: str) -> str:
    arn = sfn.start_execution(stateMachineArn=machine,
                              input=json.dumps({"ticket": ticket}))["executionArn"]

    def halt(a=arn) -> None:
        if sfn.describe_execution(executionArn=a)["status"] == "RUNNING":
            sfn.stop_execution(executionArn=a)

    ctx.on_cleanup(_gone_ok(halt, "ExecutionDoesNotExist"))
    return arn


def _take(ctx, sfn, activity: str) -> dict:
    """The next task handed out on ``activity``; GetActivityTask long-polls."""
    stop_at = time.monotonic() + _cap(ctx, 150.0)
    while True:
        task = sfn.get_activity_task(activityArn=activity, workerName="ledger-poster")
        if task.get("taskToken"):
            return task
        if time.monotonic() > stop_at:
            raise AssertionError("no activity task was handed out before the wait ran out")


def _settle(ctx, sfn, arn: str) -> dict:
    stop_at = time.monotonic() + _cap(ctx, 150.0)
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] in _FINISHED:
            return desc
        if time.monotonic() > stop_at:
            raise AssertionError(f"execution still {desc['status']!r} when the wait ran out")
        time.sleep(1.0)


def _events(sfn, arn: str) -> list:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=arn)
    return [e for page in pages for e in page["events"]]


# timing:real-time — workflow: 3 s https://docs.aws.amazon.com/step-functions/latest/dg/state-task.html
@tags("axis:rejection", "cap:c3", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data", "timing:real-time")
def run(ctx) -> None:
    """A lapsed activity heartbeat is not matched by a States.TaskFailed catcher listed first: the
    States.HeartbeatTimeout catcher takes it as States.Timeout, while a worker's own failure on the
    same Task is taken by the States.TaskFailed catcher.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
    """
    sfn = ctx.client("stepfunctions", config=Config(read_timeout=75))
    role_arn = _exec_role(ctx)

    activity_name = ctx.unique_name("sim2real-sfn-hbtf-")
    activity = sfn.create_activity(
        name=activity_name, tags=[{"key": "sim2real", "value": CHECK}])["activityArn"]
    ctx.on_cleanup(_gone_ok(lambda: sfn.delete_activity(activityArn=activity),
                            "ActivityDoesNotExist"))
    assert activity == f"arn:aws:states:{ctx.region}:{ctx.account}:activity:{activity_name}", (
        f"CreateActivity returned an ARN of an unexpected shape: {activity!r}"
    )

    machine = _new_machine(ctx, sfn, role_arn, _definition(activity))

    # Control: the worker reports its own error, which the States.TaskFailed wildcard matches.
    failed = _launch(ctx, sfn, machine, "control")
    task = _take(ctx, sfn, activity)
    assert json.loads(task["input"]) == {"ticket": "control"}, (
        f"the worker was handed {task['input']!r}, not the control execution's input"
    )
    sfn.send_task_failure(taskToken=task["taskToken"], error=_WORKER_ERROR, cause=_WORKER_CAUSE)
    done = _settle(ctx, sfn, failed)
    assert done["status"] == "SUCCEEDED", (
        f"a caught worker failure should end SUCCEEDED, the execution ended {done['status']!r}"
    )
    want = {"route": "task-failed", "ticket": "control",
            "fault": {"Error": _WORKER_ERROR, "Cause": _WORKER_CAUSE}}
    assert json.loads(done["output"]) == want, (
        f"the States.TaskFailed catcher should take the worker's error; output {done['output']!r}"
    )

    # The worker claims the task and never heartbeats.
    silent = _launch(ctx, sfn, machine, "silent")
    abandoned = _take(ctx, sfn, activity)
    assert json.loads(abandoned["input"]) == {"ticket": "silent"}, (
        f"the worker was handed {abandoned['input']!r}, not the silent execution's input"
    )
    done = _settle(ctx, sfn, silent)
    assert done["status"] == "SUCCEEDED", (
        f"a heartbeat lapse should be caught, the execution ended {done['status']!r}"
    )
    out = json.loads(done["output"])
    assert out.get("route") == "heartbeat", (
        f"the heartbeat lapse must pass over the States.TaskFailed catcher; output {out!r}"
    )
    assert out == {"route": "heartbeat", "ticket": "silent",
                   "fault": {"Error": "States.Timeout", "Cause": ""}}, (
        f"the heartbeat catcher should record States.Timeout with an empty cause; output {out!r}"
    )

    history = _events(sfn, silent)
    kinds = [e["type"] for e in history]
    assert kinds.count("ActivityScheduled") == 1 and kinds.count("ActivityTimedOut") == 1, (
        f"one scheduled and one timed-out activity expected; history types {kinds!r}"
    )
    assert "ActivityFailed" not in kinds, f"a lapse is a timeout, not a failure: {kinds!r}"
    lapse = next(e for e in history if e["type"] == "ActivityTimedOut")
    assert lapse["activityTimedOutEventDetails"].get("error") == "States.Timeout", (
        f"the timed-out event should name States.Timeout: {lapse!r}"
    )

    code, message = _refusal(lambda: sfn.send_task_success(
        taskToken=abandoned["taskToken"], output=json.dumps({"posted": True})))
    assert code == "TaskTimedOut", f"a lapsed token's success should be refused, got {code!r}"
    assert message == f"Task Timed Out: '{activity}'", (
        f"the TaskTimedOut refusal carried an unexpected message: {message!r}"
    )
    after = json.loads(sfn.describe_execution(executionArn=silent)["output"])
    assert after == out, f"the refused success changed the execution output to {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
