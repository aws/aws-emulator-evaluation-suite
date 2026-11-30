"""activity-states-branch-failed-caught-into-result-path."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "activity-states-branch-failed-caught-into-result-path"
GROUP = "activities"
SERVICES = ["stepfunctions"]

_ERROR = "States.BranchFailed"
# A deleted state machine reads DELETING for a while before it is gone.
_DELETE_WAIT_S = 360.0
_CAUSE = json.dumps({"stage": "fan-out", "detail": "one branch did not finish"})


def _budget(ctx, reserve_s: float, floor_s: float) -> float:
    """Seconds a wait may take: what the runner leaves minus a reserve, never below a floor."""
    left = ctx.time_left()
    left = 240.0 if left is None else left
    return max(floor_s, left - reserve_s)


def _undo(fn, *gone: str):
    """A teardown calling ``fn``; only the named not-found codes count as already deleted."""

    def run_it() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return run_it


def _stop_if_running(sfn, arn: str) -> None:
    if sfn.describe_execution(executionArn=arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=arn)


def _delete_machine(ctx, sfn, arn: str) -> None:
    """Delete the state machine and wait until it is gone, so its role outlives it."""
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + min(_DELETE_WAIT_S, _budget(ctx, 5.0, 10.0))
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("state machine still describable after its delete")
        time.sleep(2)


def _claim_task(ctx, sfn, activity_arn: str) -> dict:
    """Poll the activity until the running execution hands this worker a task."""
    deadline = time.monotonic() + _budget(ctx, 60.0, 20.0)
    while True:
        task = sfn.get_activity_task(activityArn=activity_arn, workerName="branch-worker")
        if task.get("taskToken"):
            return task
        if time.monotonic() > deadline:
            raise AssertionError("the activity never handed out a task for the started execution")


def _settle(ctx, sfn, arn: str) -> dict:
    deadline = time.monotonic() + _budget(ctx, 30.0, 15.0)
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING when its wait ran out: {desc['status']!r}")
        time.sleep(1)


def _history(sfn, arn: str) -> list:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=arn)
    return [event for page in pages for event in page["events"]]


def _run_once(ctx, sfn, sm_arn: str, activity_arn: str, order: str, fail: bool) -> tuple:
    exe = sfn.start_execution(stateMachineArn=sm_arn, input=json.dumps({"order": order}))
    arn = exe["executionArn"]
    ctx.on_cleanup(_undo(lambda a=arn: _stop_if_running(sfn, a), "ExecutionDoesNotExist"))
    task = _claim_task(ctx, sfn, activity_arn)
    assert json.loads(task["input"]) == {"order": order}, (
        f"the activity task carried input {task['input']!r}, expected the order {order!r}"
    )
    if fail:
        sfn.send_task_failure(taskToken=task["taskToken"], error=_ERROR, cause=_CAUSE)
    else:
        sfn.send_task_success(taskToken=task["taskToken"], output=json.dumps({"shipped": order}))
    return arn, _settle(ctx, sfn, arn)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Task whose worker reports States.BranchFailed is caught by the catcher naming it, not an
    earlier one naming another error, and its Error and Cause land at that catcher's ResultPath.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
    """
    sfn = ctx.client("stepfunctions", config=Config(read_timeout=75))
    iam = ctx.client("iam")

    activity_arn = sfn.create_activity(
        name=ctx.unique_name("sim2real-branch-act-"), tags=[{"key": "sim2real", "value": CHECK}]
    )["activityArn"]
    ctx.on_cleanup(_undo(lambda: sfn.delete_activity(activityArn=activity_arn), "ActivityDoesNotExist"))

    role_name = ctx.unique_name("sim2real-branch-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    definition = {
        "StartAt": "Work",
        "States": {
            "Work": {
                "Type": "Task",
                "Resource": activity_arn,
                "TimeoutSeconds": 240,
                "Catch": [
                    {"ErrorEquals": ["States.Timeout"], "ResultPath": "$.timedOut", "Next": "Unexpected"},
                    {"ErrorEquals": [_ERROR], "ResultPath": "$.caught", "Next": "Recovered"},
                ],
                "Next": "Done",
            },
            "Recovered": {"Type": "Pass", "End": True},
            "Done": {"Type": "Pass", "End": True},
            "Unexpected": {"Type": "Fail", "Error": "WrongCatcher"},
        },
    }
    sm_arn = None
    for attempt in range(10):
        try:
            sm_arn = sfn.create_state_machine(
                name=ctx.unique_name("sim2real-branch-sm-"), definition=json.dumps(definition),
                roleArn=role_arn, tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # A just-created role is not assumable until IAM propagates it.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_undo(lambda: _delete_machine(ctx, sfn, sm_arn), "StateMachineDoesNotExist"))

    # The legal neighbour: the same Task completed by its worker takes Next, untouched by Catch.
    ok_order = ctx.unique_name("ord-")
    _, ok_desc = _run_once(ctx, sfn, sm_arn, activity_arn, ok_order, fail=False)
    assert ok_desc["status"] == "SUCCEEDED", f"control execution ended {ok_desc['status']!r}"
    assert json.loads(ok_desc["output"]) == {"shipped": ok_order}, (
        f"control output was {ok_desc.get('output')!r}, expected the worker's result for {ok_order!r}"
    )

    order = ctx.unique_name("ord-")
    arn, desc = _run_once(ctx, sfn, sm_arn, activity_arn, order, fail=True)
    assert desc["status"] == "SUCCEEDED", (
        f"a caught {_ERROR} must let the execution succeed; it ended {desc['status']!r} "
        f"with error {desc.get('error')!r}"
    )
    out = json.loads(desc["output"])
    assert out == {"order": order, "caught": {"Error": _ERROR, "Cause": _CAUSE}}, (
        f"the catcher's ResultPath must hold the reported Error and Cause beside the input; got {out!r}"
    )

    events = _history(sfn, arn)
    failed = [e["activityFailedEventDetails"] for e in events if e["type"] == "ActivityFailed"]
    assert failed == [{"error": _ERROR, "cause": _CAUSE}], (
        f"history must record one ActivityFailed with the reported error and cause; got {failed!r}"
    )
    entered = [e["stateEnteredEventDetails"]["name"] for e in events if e["type"] == "PassStateEntered"]
    assert entered == ["Recovered"], f"after the failure the execution entered {entered!r}, not Recovered"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
