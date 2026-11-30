"""activity-task-tolerated-failure-threshold-error-retried-then-succeeds."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "activity-task-tolerated-failure-threshold-error-retried-then-succeeds"
GROUP = "error-handling"
SERVICES = ["stepfunctions"]

_RESERVED = "States.ExceedToleratedFailureThreshold"
_SIBLING = "States.ItemReaderFailed"
_LABEL = "threshold-retry"


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _cleanup_call(undo, *absent_codes: str):
    """A teardown that treats only ``absent_codes`` as already gone and raises anything else."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent_codes:
                raise

    return go


def _assumable_role(ctx) -> str:
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-sfn-thr-")
    doc = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"Service": "states.amazonaws.com"}}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(doc),
                          Tags=[{"Key": "sim2real", "Value": _LABEL}])["Role"]["Arn"]
    ctx.on_cleanup(_cleanup_call(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    return arn


def _poll_task(ctx, sfn, activity: str) -> dict:
    limit = time.monotonic() + max(30.0, min(120.0, _time_left(ctx) - 60))
    while time.monotonic() < limit:
        got = sfn.get_activity_task(activityArn=activity, workerName="threshold-worker")
        if got.get("taskToken"):
            return got
    raise AssertionError("no activity task was handed out while the execution ran")


def _terminal(ctx, sfn, execution: str) -> dict:
    limit = time.monotonic() + max(30.0, min(120.0, _time_left(ctx) - 60))
    while True:
        seen = sfn.describe_execution(executionArn=execution)
        if seen["status"] != "RUNNING":
            return seen
        if time.monotonic() > limit:
            raise AssertionError("the execution never left RUNNING")
        time.sleep(1)


def _history(sfn, execution: str) -> list:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=execution)
    return [e for page in pages for e in page["events"]]


def _launch(ctx, sfn, machine: str, body: dict) -> str:
    arn = sfn.start_execution(stateMachineArn=machine, input=json.dumps(body))["executionArn"]

    def halt(a=arn) -> None:
        if sfn.describe_execution(executionArn=a)["status"] == "RUNNING":
            sfn.stop_execution(executionArn=a)

    ctx.on_cleanup(halt)
    return arn


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A Task Retry naming States.ExceedToleratedFailureThreshold retries a worker failure that
    reports that error, and the next attempt's success becomes the execution's output; another
    reserved name the Retry does not list fails the execution unretried.
    """
    sfn = ctx.client("stepfunctions")
    role = _assumable_role(ctx)
    tag = [{"key": "sim2real", "value": _LABEL}]
    activity = sfn.create_activity(name=ctx.unique_name("sim2real-act-thr-"), tags=tag)["activityArn"]
    ctx.on_cleanup(_cleanup_call(lambda: sfn.delete_activity(activityArn=activity),
                                 "ActivityDoesNotExist"))
    machine_def = {"StartAt": "Batch", "States": {"Batch": {
        "Type": "Task", "Resource": activity, "TimeoutSeconds": 300, "End": True,
        "Retry": [{"ErrorEquals": [_RESERVED], "IntervalSeconds": 1, "MaxAttempts": 2,
                   "BackoffRate": 1.0}]}}}
    name = ctx.unique_name("sim2real-sm-thr-")
    for attempt in range(10):
        try:
            machine = sfn.create_state_machine(name=name, definition=json.dumps(machine_def),
                                               roleArn=role, tags=tag)["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_cleanup_call(lambda: sfn.delete_state_machine(stateMachineArn=machine),
                                 "StateMachineDoesNotExist"))

    body = {"batch": 9}
    execution = _launch(ctx, sfn, machine, body)
    task = _poll_task(ctx, sfn, activity)
    sfn.send_task_failure(taskToken=task["taskToken"], error=_RESERVED, cause="too many items")
    again = _poll_task(ctx, sfn, activity)
    assert json.loads(again["input"]) == body, f"retried attempt received {again['input']!r}"
    sfn.send_task_success(taskToken=again["taskToken"], output=json.dumps({"processed": 9}))
    end = _terminal(ctx, sfn, execution)
    assert end["status"] == "SUCCEEDED", f"ended {end['status']!r} error={end.get('error')!r}"
    assert json.loads(end["output"]) == {"processed": 9}, f"execution output {end['output']!r}"
    events = _history(sfn, execution)
    scheduled = sum(1 for e in events if e["type"] == "ActivityScheduled")
    assert scheduled == 2, f"the activity was scheduled {scheduled} time(s), expected 2"
    reported = [e["activityFailedEventDetails"].get("error") for e in events
                if e["type"] == "ActivityFailed"]
    assert reported == [_RESERVED], f"failures in history: {reported!r}"

    sibling = _launch(ctx, sfn, machine, body)
    task = _poll_task(ctx, sfn, activity)
    sfn.send_task_failure(taskToken=task["taskToken"], error=_SIBLING, cause="reader broke")
    end = _terminal(ctx, sfn, sibling)
    assert (end["status"], end.get("error"), end.get("cause")) == (
        "FAILED", _SIBLING, "reader broke"
    ), f"an unlisted reserved error ended {end['status']!r} {end.get('error')!r}"
    scheduled = sum(1 for e in _history(sfn, sibling) if e["type"] == "ActivityScheduled")
    assert scheduled == 1, f"an unlisted reserved error was retried: {scheduled} attempts"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
