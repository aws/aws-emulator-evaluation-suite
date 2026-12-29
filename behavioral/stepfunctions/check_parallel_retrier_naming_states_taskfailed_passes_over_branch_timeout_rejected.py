"""parallel-retrier-naming-states-taskfailed-passes-over-branch-timeout-rejected."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "parallel-retrier-naming-states-taskfailed-passes-over-branch-timeout-rejected"
GROUP = "error-handling"
SERVICES = ["stepfunctions"]

_DELETE_WAIT_S = 180.0



def _gone(undo, *missing: str):
    """Cleanup that runs ``undo``; only the listed not-found codes count as already gone."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return call


def _budget(ctx, cap: float) -> float:
    """A wait bound: ``cap`` seconds, trimmed to the runner's time left less a reserve."""
    left = ctx.time_left()
    left = 280.0 if left is None else left
    return max(5.0, min(cap, left - 30.0))


def _role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-sfnerr-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                       "Principal": {"Service": "states.amazonaws.com"}}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return arn


def _retire(sfn, arn: str) -> None:
    """Delete a state machine and wait until it is no longer described, so its role outlives it."""
    sfn.delete_state_machine(stateMachineArn=arn)
    # A fixed bound: the runner's check budget may already be spent when cleanup runs.
    deadline = time.monotonic() + _DELETE_WAIT_S
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("a deleted state machine was still described when cleanup ended")
        time.sleep(2)


def _machine(ctx, sfn, role_arn: str, definition: dict) -> str:
    delay = 1.0
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=ctx.unique_name("sim2real-sfnerr-sm-"), definition=json.dumps(definition),
                roleArn=role_arn, tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # A role made moments ago is refused until Step Functions can assume it.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 10.0)
    ctx.on_cleanup(_gone(lambda a=arn: _retire(sfn, a), "StateMachineDoesNotExist"))
    return arn


def _halt(sfn, arn: str) -> None:
    if sfn.describe_execution(executionArn=arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=arn, error="Teardown", cause="check finished")


def _start(ctx, sfn, machine_arn: str, payload: dict) -> str:
    arn = sfn.start_execution(stateMachineArn=machine_arn, input=json.dumps(payload))["executionArn"]
    ctx.on_cleanup(_gone(lambda a=arn: _halt(sfn, a), "ExecutionDoesNotExist"))
    return arn


def _next_task(ctx, sfn, activity_arn: str) -> dict:
    """Long-poll the activity until it hands out a task, bounded by the runner's budget."""
    deadline = time.monotonic() + _budget(ctx, 150.0)
    while True:
        task = sfn.get_activity_task(activityArn=activity_arn, workerName="sim2real-worker")
        if task.get("taskToken"):
            return task
        if time.monotonic() > deadline:
            raise AssertionError("the activity handed out no task while the execution ran")


def _finish(ctx, sfn, arn: str) -> dict:
    deadline = time.monotonic() + _budget(ctx, 120.0)
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"the execution was still RUNNING after {_budget(ctx, 120.0)!r}s")
        time.sleep(1)


def _history(sfn, arn: str) -> list:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=arn)
    return [event for page in pages for event in page["events"]]


_BRANCH_TIMEOUT_S = 5


def _definition(activity_arn: str, retry_on: str) -> dict:
    return {
        "StartAt": "Fanout",
        "States": {
            "Fanout": {
                "Type": "Parallel",
                "Branches": [{
                    "StartAt": "Await",
                    "States": {
                        "Await": {"Type": "Task", "Resource": activity_arn,
                                  "TimeoutSeconds": _BRANCH_TIMEOUT_S, "End": True},
                    },
                }],
                "Retry": [{"ErrorEquals": [retry_on], "IntervalSeconds": 1, "MaxAttempts": 1,
                           "BackoffRate": 1.0}],
                "End": True,
            }
        },
    }


def _scheduled(sfn, arn: str) -> list:
    return [e for e in _history(sfn, arn) if e["type"] == "ActivityScheduled"]


def _await_rerun(ctx, sfn, arn: str) -> None:
    """Wait until the history shows the timed-out branch task scheduled a second time."""
    deadline = time.monotonic() + _budget(ctx, 120.0)
    while len(_scheduled(sfn, arn)) < 2:
        if sfn.describe_execution(executionArn=arn)["status"] != "RUNNING":
            raise AssertionError("the execution ended before the timed-out branch was re-run")
        if time.monotonic() > deadline:
            raise AssertionError("the timed-out branch task was never scheduled again")
        time.sleep(2)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A Parallel retrier naming States.TaskFailed does not match a branch Task's States.Timeout
    from a lapsed activity task, so the execution fails with it after one attempt; the same
    Parallel with a retrier naming States.Timeout re-runs the branch and succeeds.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
    """
    sfn = ctx.client("stepfunctions", config=Config(read_timeout=75))
    iam = ctx.client("iam")

    activity_arn = sfn.create_activity(
        name=ctx.unique_name("sim2real-sfnerr-act-"), tags=[{"key": "sim2real", "value": CHECK}]
    )["activityArn"]
    ctx.on_cleanup(_gone(lambda a=activity_arn: sfn.delete_activity(activityArn=a),
                         "ActivityDoesNotExist"))
    role_arn = _role(ctx, iam)
    named = _machine(ctx, sfn, role_arn, _definition(activity_arn, "States.Timeout"))
    wildcard = _machine(ctx, sfn, role_arn, _definition(activity_arn, "States.TaskFailed"))

    # The positive control: the worker takes the first attempt and lets it lapse; it is re-run.
    payload = {"entry": ctx.unique_name("entry-")}
    arn = _start(ctx, sfn, named, payload)
    lapsed = _next_task(ctx, sfn, activity_arn)
    _await_rerun(ctx, sfn, arn)
    task = _next_task(ctx, sfn, activity_arn)
    assert task["taskToken"] != lapsed["taskToken"], "the rerun handed out the lapsed attempt's token"
    assert json.loads(task["input"]) == payload, f"the rerun branch received {task['input']!r}"
    done = {"done": payload["entry"]}
    sfn.send_task_success(taskToken=task["taskToken"], output=json.dumps(done))
    desc = _finish(ctx, sfn, arn)
    assert desc["status"] == "SUCCEEDED", (
        f"with a retrier naming States.Timeout the execution ended {desc['status']!r} "
        f"with error {desc.get('error')!r}"
    )
    assert json.loads(desc["output"]) == [done], f"the Parallel output was {desc.get('output')!r}"

    # The refusal: the wildcard retrier passes over States.Timeout.
    arn2 = _start(ctx, sfn, wildcard, {"entry": ctx.unique_name("entry-")})
    _next_task(ctx, sfn, activity_arn)
    desc2 = _finish(ctx, sfn, arn2)
    ended = (desc2["status"], desc2.get("error"))
    assert ended == ("FAILED", "States.Timeout"), (
        f"a retrier naming States.TaskFailed must not take a branch timeout; got {ended!r}"
    )
    events = _history(sfn, arn2)
    scheduled = [e for e in events if e["type"] == "ActivityScheduled"]
    timed_out = [e for e in events if e["type"] == "ActivityTimedOut"]
    assert len(scheduled) == 1, f"the branch timeout was re-run: {len(scheduled)} attempts"
    assert len(timed_out) == 1, f"expected one ActivityTimedOut event, history shows {len(timed_out)}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
