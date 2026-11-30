"""retried-activity-refuses-the-failed-attempts-token-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "retried-activity-refuses-the-failed-attempts-token-rejected"
GROUP = "error-handling"
SERVICES = ["stepfunctions"]

_THROTTLED = "Lambda.TooManyRequestsException"
_MARK = "stale-token-after-retry"


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _undo_unless_missing(undo, *missing: str):
    """Cleanup that accepts only the resource's not-found codes and raises any other failure."""

    def act() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return act


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success is itself a failure of the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _await_task(ctx, sfn, activity: str) -> dict:
    stop_at = time.monotonic() + max(30.0, min(120.0, _time_left(ctx) - 60))
    while time.monotonic() < stop_at:
        handed = sfn.get_activity_task(activityArn=activity, workerName="stale-worker")
        if handed.get("taskToken"):
            return handed
    raise AssertionError("the activity handed out no task while its execution was running")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """Once a Retry schedules a new attempt, the failed attempt's task token is refused and leaves
    the execution waiting on the new attempt, whose own token completes it.
    """
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-sfn-stale-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
                           Tags=[{"Key": "sim2real", "Value": _MARK}])["Role"]["Arn"]
    ctx.on_cleanup(_undo_unless_missing(lambda: iam.delete_role(RoleName=role_name),
                                        "NoSuchEntity"))
    tag = [{"key": "sim2real", "value": _MARK}]
    activity = sfn.create_activity(name=ctx.unique_name("sim2real-act-stale-"),
                                   tags=tag)["activityArn"]
    ctx.on_cleanup(_undo_unless_missing(lambda: sfn.delete_activity(activityArn=activity),
                                        "ActivityDoesNotExist"))
    spec = {"StartAt": "Call", "States": {"Call": {
        "Type": "Task", "Resource": activity, "TimeoutSeconds": 300, "End": True,
        "Retry": [{"ErrorEquals": [_THROTTLED], "IntervalSeconds": 1, "MaxAttempts": 1,
                   "BackoffRate": 1.0}]}}}
    machine_name = ctx.unique_name("sim2real-sm-stale-")
    for attempt in range(10):
        try:
            machine = sfn.create_state_machine(name=machine_name, definition=json.dumps(spec),
                                               roleArn=role, tags=tag)["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_undo_unless_missing(
        lambda: sfn.delete_state_machine(stateMachineArn=machine), "StateMachineDoesNotExist"))

    execution = sfn.start_execution(stateMachineArn=machine,
                                    input=json.dumps({"call": 1}))["executionArn"]

    def stop_running() -> None:
        if sfn.describe_execution(executionArn=execution)["status"] == "RUNNING":
            sfn.stop_execution(executionArn=execution)

    ctx.on_cleanup(stop_running)
    first = _await_task(ctx, sfn, activity)
    sfn.send_task_failure(taskToken=first["taskToken"], error=_THROTTLED, cause="slow down")
    second = _await_task(ctx, sfn, activity)
    assert second["taskToken"] != first["taskToken"], "the retried attempt reused the old token"

    code, message = _refusal(lambda: sfn.send_task_success(
        taskToken=first["taskToken"], output=json.dumps({"from": "stale"})))
    assert code == "TaskTimedOut", f"the failed attempt's token was refused with {code!r}"
    expected = f"Task Timed Out: '{activity}'"
    assert message == expected, f"refusal message {message!r}, expected {expected!r}"
    still = sfn.describe_execution(executionArn=execution)
    assert still["status"] == "RUNNING", f"the refused token moved the execution to {still!r}"
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=execution)
    kinds = [e["type"] for page in pages for e in page["events"]]
    assert "ActivitySucceeded" not in kinds, f"the refused token recorded a success: {kinds!r}"

    sfn.send_task_success(taskToken=second["taskToken"], output=json.dumps({"from": "retry"}))
    stop_at = time.monotonic() + max(30.0, min(120.0, _time_left(ctx) - 60))
    while True:
        end = sfn.describe_execution(executionArn=execution)
        if end["status"] != "RUNNING":
            break
        if time.monotonic() > stop_at:
            raise AssertionError("the execution never finished after the retry's success")
        time.sleep(1)
    assert end["status"] == "SUCCEEDED", f"ended {end['status']!r} error={end.get('error')!r}"
    assert json.loads(end["output"]) == {"from": "retry"}, f"execution output {end['output']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
