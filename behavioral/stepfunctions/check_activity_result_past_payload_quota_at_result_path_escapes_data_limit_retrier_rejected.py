"""activity-result-past-payload-quota-at-result-path-escapes-data-limit-retrier-rejected."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "activity-result-past-payload-quota-at-result-path-escapes-data-limit-retrier-rejected"
GROUP = "error_handling"
SERVICES = ["stepfunctions"]

_LABEL = "result-quota-retry"
_SFN_TAGS = [{"key": "sim2real", "value": _LABEL}]
_ASSUME = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
# Each half fits the 256 KiB payload quota alone; the input with the result placed beside it
# is about 300 000 bytes, past the quota.
_HALF = 150_000
_AGAIN = "Worker.TryAgain"
_CAUSE = ("The state/task 'Collect' returned a result with a size exceeding the maximum "
          "number of bytes service limit.")


def _undo(fn, *gone: str):
    """Cleanup calling ``fn``; only the resource's own not-found codes are swallowed."""
    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise
    return call


def _budget(ctx, reserve_s: float = 40.0) -> float:
    left = ctx.time_left()
    return max(30.0, (left if left is not None else 240.0) - reserve_s)


def _remove_machine(sfn, arn: str) -> None:
    """Delete the state machine and wait until it reads DELETING or gone, so no execution can
    start under its role once the role is removed."""
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
            raise
    deadline = time.monotonic() + 30.0
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn).get("status")
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if status == "DELETING":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine still {status!r} 30 s after its delete")
        time.sleep(2)


def _stop(sfn, arn: str) -> None:
    try:
        if sfn.describe_execution(executionArn=arn)["status"] == "RUNNING":
            sfn.stop_execution(executionArn=arn, error="Teardown", cause="check finished")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ExecutionDoesNotExist":
            raise


def _history(sfn, arn: str) -> list:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=arn)
    return [e for page in pages for e in page["events"]]


def _scheduled(sfn, arn: str) -> int:
    return sum(1 for e in _history(sfn, arn) if e["type"] == "ActivityScheduled")


def _claim(ctx, poller, activity: str) -> dict:
    """Long-poll the activity until a task is handed out."""
    deadline = time.monotonic() + _budget(ctx)
    while time.monotonic() < deadline:
        task = poller.get_activity_task(activityArn=activity, workerName="result-worker")
        if task.get("taskToken"):
            return task
    raise AssertionError("no activity task was handed out before the deadline")


def _settle(ctx, sfn, arn: str, done) -> dict:
    """Poll the execution until ``done(description)`` holds; raises at the deadline."""
    deadline = time.monotonic() + _budget(ctx)
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if done(desc):
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution never settled; last status {desc['status']!r}")
        time.sleep(1)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A worker result whose ResultPath placement pushes the Task's output past the payload quota
    fails the execution with States.DataLimitExceeded after one attempt, past a Retry naming it,
    while that same Retry re-runs a named worker error and a small result succeeds.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/service-quotas.html
    """
    sfn = ctx.client("stepfunctions")
    poller = ctx.client("stepfunctions", config=Config(read_timeout=75))
    iam = ctx.client("iam")

    role = ctx.unique_name("sim2real-sfn-rq-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(_ASSUME),
                               Tags=[{"Key": "sim2real", "Value": _LABEL}])["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda n=role: iam.delete_role(RoleName=n), "NoSuchEntity"))
    activity = sfn.create_activity(name=ctx.unique_name("sim2real-sfn-rq-act-"),
                                   tags=_SFN_TAGS)["activityArn"]
    ctx.on_cleanup(_undo(lambda a=activity: sfn.delete_activity(activityArn=a),
                         "ActivityDoesNotExist"))

    definition = {
        "StartAt": "Collect",
        "States": {
            "Collect": {
                "Type": "Task",
                "Resource": activity,
                "TimeoutSeconds": 200,
                "ResultPath": "$.result",
                "Retry": [{"ErrorEquals": ["States.DataLimitExceeded", _AGAIN],
                           "IntervalSeconds": 1, "MaxAttempts": 1, "BackoffRate": 1.0}],
                "End": True,
            }
        },
    }
    name = ctx.unique_name("sim2real-sfn-rq-")
    for attempt in range(10):
        try:
            machine = sfn.create_state_machine(name=name, definition=json.dumps(definition),
                                               roleArn=role_arn, tags=_SFN_TAGS)["stateMachineArn"]
            break
        except ClientError as exc:
            # A new role is not assumable by the service at once, and nothing reports when it is.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    ctx.on_cleanup(lambda a=machine: _remove_machine(sfn, a))
    # The activity is deleted again before the machine, so a slow machine teardown cannot
    # strand it; the delete registered at its create stays as the backstop.
    ctx.on_cleanup(_undo(lambda a=activity: sfn.delete_activity(activityArn=a),
                         "ActivityDoesNotExist"))

    pad = "p" * _HALF
    small = {"rows": 3}

    # Control: the retrier is live. A named worker error is retried, and the retried small
    # result is placed beside the large input.
    control = sfn.start_execution(stateMachineArn=machine,
                                  input=json.dumps({"pad": pad}))["executionArn"]
    ctx.on_cleanup(lambda a=control: _stop(sfn, a))
    task = _claim(ctx, poller, activity)
    sfn.send_task_failure(taskToken=task["taskToken"], error=_AGAIN, cause="transient")
    retried = _claim(ctx, poller, activity)
    assert json.loads(retried["input"]) == {"pad": pad}, (
        "the retried control attempt was handed an input other than the original one"
    )
    sfn.send_task_success(taskToken=retried["taskToken"], output=json.dumps(small))
    ok = _settle(ctx, sfn, control, lambda d: d["status"] != "RUNNING")
    assert ok["status"] == "SUCCEEDED", (
        f"the retried small result ended the control {ok['status']!r} "
        f"with error {ok.get('error')!r}"
    )
    assert json.loads(ok["output"]) == {"pad": pad, "result": small}, (
        f"control output keys {sorted(json.loads(ok['output']))!r}, expected pad and result"
    )
    assert _scheduled(sfn, control) == 2, "the named worker error was not retried exactly once"

    execution = sfn.start_execution(stateMachineArn=machine,
                                    input=json.dumps({"pad": pad}))["executionArn"]
    ctx.on_cleanup(lambda a=execution: _stop(sfn, a))
    first = _claim(ctx, poller, activity)
    sfn.send_task_success(taskToken=first["taskToken"], output=json.dumps({"blob": "b" * _HALF}))
    ended = _settle(ctx, sfn, execution,
                    lambda d: d["status"] != "RUNNING" or _scheduled(sfn, execution) >= 2)
    kinds = [e["type"] for e in _history(sfn, execution)]
    assert kinds.count("ActivityScheduled") == 1, (
        f"the oversized result was retried by the retrier naming States.DataLimitExceeded: {kinds!r}"
    )
    got = (ended["status"], ended.get("error"), ended.get("cause"))
    assert got == ("FAILED", "States.DataLimitExceeded", _CAUSE), (
        f"the oversized result ended the execution as {got[0]!r} {got[1]!r} "
        f"cause {(got[2] or '')[:200]!r}"
    )
    assert "output" not in ended, "a failed execution reported an output"
    assert "TaskStateExited" not in kinds, f"the Task state exited normally: {kinds!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
