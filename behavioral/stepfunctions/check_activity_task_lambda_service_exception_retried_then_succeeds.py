"""activity-task-lambda-service-exception-retried-then-succeeds."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "activity-task-lambda-service-exception-retried-then-succeeds"
GROUP = "error-handling"
SERVICES = ["stepfunctions"]

_NAMED = "Lambda.ServiceException"
_UNNAMED = "Lambda.SdkClientException"
_TAG = [{"key": "sim2real", "value": "activity-retry-named-error"}]


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _gone_or_raise(undo, *codes: str):
    """Run ``undo`` at cleanup; only the given not-found codes count as already deleted."""

    def run_it() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return run_it


def _execution_role(ctx) -> str:
    """A role Step Functions can assume; an activity task needs no permission policy."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-sfn-exec-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "states.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": "activity-retry-named-error"}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone_or_raise(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _make_machine(ctx, sfn, role_arn: str, definition: dict) -> str:
    """Create the state machine, retrying while the new role is not yet assumable."""
    name = ctx.unique_name("sim2real-sfn-retry-")
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn, tags=_TAG,
            )["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_gone_or_raise(lambda a=arn: sfn.delete_state_machine(stateMachineArn=a),
                                  "StateMachineDoesNotExist"))
    return arn


def _start(ctx, sfn, machine: str, payload: dict) -> str:
    arn = sfn.start_execution(stateMachineArn=machine, input=json.dumps(payload))["executionArn"]

    def stop_if_running(a=arn) -> None:
        if sfn.describe_execution(executionArn=a)["status"] == "RUNNING":
            sfn.stop_execution(executionArn=a)

    ctx.on_cleanup(stop_if_running)
    return arn


def _next_task(ctx, sfn, activity: str) -> dict:
    """Poll the activity as a worker until it hands out a task."""
    deadline = time.monotonic() + max(30.0, min(120.0, _time_left(ctx) - 60))
    while time.monotonic() < deadline:
        task = sfn.get_activity_task(activityArn=activity, workerName="retry-worker")
        if task.get("taskToken"):
            return task
    raise AssertionError("the activity handed out no task while its execution was running")


def _finished(ctx, sfn, execution: str) -> dict:
    deadline = time.monotonic() + max(30.0, min(120.0, _time_left(ctx) - 60))
    while True:
        desc = sfn.describe_execution(executionArn=execution)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING at its deadline: {desc['status']!r}")
        time.sleep(1)


def _events(sfn, execution: str) -> list:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=execution)
    return [e for page in pages for e in page["events"]]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A Task's Retry naming Lambda.ServiceException re-runs the task with its original input after
    a worker reports that error, and the retried attempt's result becomes the output; an error
    the Retry does not name fails the execution after one attempt.
    """
    sfn = ctx.client("stepfunctions")
    role_arn = _execution_role(ctx)
    activity = sfn.create_activity(name=ctx.unique_name("sim2real-act-"), tags=_TAG)["activityArn"]
    ctx.on_cleanup(_gone_or_raise(lambda: sfn.delete_activity(activityArn=activity),
                                  "ActivityDoesNotExist"))
    definition = {
        "StartAt": "Work",
        "States": {
            "Work": {
                "Type": "Task",
                "Resource": activity,
                "TimeoutSeconds": 300,
                "Retry": [{"ErrorEquals": [_NAMED], "IntervalSeconds": 1,
                           "MaxAttempts": 1, "BackoffRate": 1.0}],
                "End": True,
            }
        },
    }
    machine = _make_machine(ctx, sfn, role_arn, definition)

    payload = {"order": "o-17", "lines": [3, 4]}
    execution = _start(ctx, sfn, machine, payload)
    first = _next_task(ctx, sfn, activity)
    assert json.loads(first["input"]) == payload, f"first attempt got input {first['input']!r}"
    sfn.send_task_failure(taskToken=first["taskToken"], error=_NAMED, cause="transient")
    second = _next_task(ctx, sfn, activity)
    assert json.loads(second["input"]) == payload, (
        f"the retried attempt got input {second['input']!r}, expected the original {payload!r}"
    )
    sfn.send_task_success(taskToken=second["taskToken"], output=json.dumps({"attempt": 2}))
    done = _finished(ctx, sfn, execution)
    assert done["status"] == "SUCCEEDED", (
        f"after a retried {_NAMED} the execution ended {done['status']!r} "
        f"with error {done.get('error')!r}"
    )
    assert json.loads(done["output"]) == {"attempt": 2}, f"output was {done['output']!r}"
    kinds = [e["type"] for e in _events(sfn, execution)]
    assert kinds.count("ActivityScheduled") == 2, f"history scheduled the activity: {kinds!r}"
    failed = [e["activityFailedEventDetails"] for e in _events(sfn, execution)
              if e["type"] == "ActivityFailed"]
    assert [f.get("error") for f in failed] == [_NAMED], f"recorded failures: {failed!r}"

    control = _start(ctx, sfn, machine, payload)
    only = _next_task(ctx, sfn, activity)
    sfn.send_task_failure(taskToken=only["taskToken"], error=_UNNAMED, cause="not retried")
    ended = _finished(ctx, sfn, control)
    assert (ended["status"], ended.get("error"), ended.get("cause")) == (
        "FAILED", _UNNAMED, "not retried"
    ), f"an error no retrier names ended as {ended['status']!r} {ended.get('error')!r}"
    control_kinds = [e["type"] for e in _events(sfn, control)]
    assert control_kinds.count("ActivityScheduled") == 1, (
        f"an error no retrier names was retried: {control_kinds!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
