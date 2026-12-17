"""catcher-after-exhausted-retrier-receives-final-attempt-cause."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "catcher-after-exhausted-retrier-receives-final-attempt-cause"
GROUP = "error_handling"
SERVICES = ["stepfunctions"]

_BUSY = "Ledger.Busy"
_RETRIES = 2
_FINISHED = {"SUCCEEDED", "FAILED", "TIMED_OUT", "ABORTED"}


def _definition(activity_arn: str) -> str:
    return json.dumps({
        "StartAt": "Post",
        "States": {
            "Post": {
                "Type": "Task",
                "Resource": activity_arn,
                "TimeoutSeconds": 90,
                "Retry": [{"ErrorEquals": [_BUSY], "IntervalSeconds": 1,
                           "MaxAttempts": _RETRIES, "BackoffRate": 1.0}],
                "Catch": [{"ErrorEquals": [_BUSY], "ResultPath": "$.fault", "Next": "GaveUp"}],
                "Next": "Posted",
            },
            "GaveUp": {"Type": "Pass", "End": True},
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


def _exec_role(ctx) -> str:
    """A role Step Functions may assume; an activity Task needs no permissions."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-sfn-lastcause-")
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
    name = ctx.unique_name("sim2real-sfn-lastcause-")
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


def _take(ctx, sfn, activity: str) -> dict:
    """The next task handed out on ``activity``; GetActivityTask long-polls."""
    stop_at = time.monotonic() + _cap(ctx, 120.0)
    while True:
        task = sfn.get_activity_task(activityArn=activity, workerName="ledger-poster")
        if task.get("taskToken"):
            return task
        if time.monotonic() > stop_at:
            raise AssertionError("no activity task was handed out before the wait ran out")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Once a retrier's attempts are spent, the catcher records the final attempt's error and
    cause, not the first one's; every attempt is handed the state's original input.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
    """
    sfn = ctx.client("stepfunctions", config=Config(read_timeout=75))
    role_arn = _exec_role(ctx)

    activity_name = ctx.unique_name("sim2real-sfn-lastcause-")
    activity = sfn.create_activity(
        name=activity_name, tags=[{"key": "sim2real", "value": CHECK}])["activityArn"]
    ctx.on_cleanup(_gone_ok(lambda: sfn.delete_activity(activityArn=activity),
                            "ActivityDoesNotExist"))
    assert activity == f"arn:aws:states:{ctx.region}:{ctx.account}:activity:{activity_name}", (
        f"CreateActivity returned an ARN of an unexpected shape: {activity!r}"
    )

    machine = _new_machine(ctx, sfn, role_arn, _definition(activity))
    payload = {"batch": "nightly-close", "lines": 3}
    execution = sfn.start_execution(stateMachineArn=machine,
                                    input=json.dumps(payload))["executionArn"]

    def halt(a=execution) -> None:
        if sfn.describe_execution(executionArn=a)["status"] == "RUNNING":
            sfn.stop_execution(executionArn=a)

    ctx.on_cleanup(_gone_ok(halt, "ExecutionDoesNotExist"))

    # The worker answers each attempt with a cause only that attempt carries.
    tokens = []
    for attempt in range(1, _RETRIES + 2):
        task = _take(ctx, sfn, activity)
        assert json.loads(task["input"]) == payload, (
            f"attempt {attempt} was handed {task['input']!r}, not the state's input {payload!r}"
        )
        assert task["taskToken"] not in tokens, f"attempt {attempt} reused an earlier task token"
        tokens.append(task["taskToken"])
        sfn.send_task_failure(taskToken=task["taskToken"], error=_BUSY,
                              cause=f"ledger busy on attempt {attempt}")

    stop_at = time.monotonic() + _cap(ctx, 120.0)
    while True:
        done = sfn.describe_execution(executionArn=execution)
        if done["status"] in _FINISHED:
            break
        if time.monotonic() > stop_at:
            raise AssertionError(f"execution still {done['status']!r} when the wait ran out")
        time.sleep(1.0)

    assert done["status"] == "SUCCEEDED", (
        f"the exhausted retrier's error should be caught, the execution ended {done['status']!r}"
    )
    final = f"ledger busy on attempt {_RETRIES + 1}"
    out = json.loads(done["output"])
    assert out == {**payload, "fault": {"Error": _BUSY, "Cause": final}}, (
        f"the catcher should record the final attempt's cause {final!r}; output {out!r}"
    )

    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=execution)
    events = [e for page in pages for e in page["events"]]
    causes = [e["activityFailedEventDetails"].get("cause") for e in events
              if e["type"] == "ActivityFailed"]
    want = [f"ledger busy on attempt {n}" for n in range(1, _RETRIES + 2)]
    assert causes == want, f"history should hold each attempt's failure in turn: {causes!r}"
    scheduled = sum(1 for e in events if e["type"] == "ActivityScheduled")
    assert scheduled == _RETRIES + 1, (
        f"MaxAttempts {_RETRIES} allows {_RETRIES + 1} attempts, history scheduled {scheduled}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
