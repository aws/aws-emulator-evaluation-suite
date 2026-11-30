"""jsonata-task-arguments-evaluation-error-retried-by-named-retrier."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-task-arguments-evaluation-error-retried-by-named-retrier"
GROUP = "error-handling"
SERVICES = ["stepfunctions"]

_EVAL = "States.QueryEvaluationError"
# The first attempt casts a non-numeric string, which JSONata refuses; a retry sees RetryCount 1.
_ARGS = ("{% $states.context.State.RetryCount = 0 ? $number('seven') : "
         "{'attempt': $states.context.State.RetryCount, 'job': $states.input.job} %}")
_TRUST_DOC = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _quiet_missing(fn, *missing: str):
    """Cleanup that runs ``fn`` and re-raises anything but the ``missing`` codes."""

    def inner() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return inner


def _gone(sfn, arn: str, budget_s: float) -> None:
    """Read the machine until DescribeStateMachine says not found or DELETING."""
    end = time.monotonic() + budget_s
    while True:
        try:
            st = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if st == "DELETING":
            return
        if time.monotonic() > end:
            raise AssertionError(f"state machine still {st!r} after {budget_s}s")
        time.sleep(2)


def _definition(act_arn: str, retry_on: str) -> dict:
    """A JSONata Task on the activity whose single retrier names ``retry_on``."""
    return {
        "QueryLanguage": "JSONata",
        "StartAt": "Work",
        "States": {
            "Work": {
                "Type": "Task", "Resource": act_arn, "TimeoutSeconds": 180,
                "Arguments": _ARGS,
                "Retry": [{"ErrorEquals": [retry_on], "IntervalSeconds": 1, "MaxAttempts": 2,
                           "BackoffRate": 1.0}],
                "End": True,
            },
        },
    }


def _new_machine(ctx, sfn, definition: dict, role_arn: str) -> str:
    """Create one machine, backing off while its just-created role is not yet assumable."""
    name = ctx.unique_name("sim2real-sfn-qe-")
    for k in range(8):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or k == 7:
                raise
            time.sleep(min(2 ** k, 15))
            continue
        ctx.on_cleanup(lambda a=arn: _gone(sfn, a, max(10.0, min(60.0, _time_left(ctx)))))
        ctx.on_cleanup(_quiet_missing(lambda a=arn: sfn.delete_state_machine(stateMachineArn=a),
                                      "StateMachineDoesNotExist"))
        return arn
    raise AssertionError("unreachable")


def _start(ctx, sfn, sm_arn: str) -> str:
    ex = sfn.start_execution(stateMachineArn=sm_arn, name=ctx.unique_name("qe-"),
                             input=json.dumps({"job": "batch-3"}))["executionArn"]
    ctx.on_cleanup(_quiet_missing(lambda e=ex: sfn.stop_execution(executionArn=e),
                                  "ExecutionDoesNotExist"))
    return ex


def _settle(ctx, sfn, ex: str) -> tuple:
    """Poll to a terminal status; return (describe, history event types)."""
    end = time.monotonic() + max(10.0, min(120.0, _time_left(ctx) - 30))
    while True:
        desc = sfn.describe_execution(executionArn=ex)
        if desc["status"] != "RUNNING":
            break
        if time.monotonic() > end:
            raise AssertionError("execution still RUNNING")
        time.sleep(1)
    kinds = [ev["type"] for page in sfn.get_paginator("get_execution_history").paginate(
        executionArn=ex) for ev in page["events"]]
    return desc, kinds


@tags("axis:happy-path", "cap:c3", "cap:c7", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A JSONata Arguments failure in a Task raises States.QueryEvaluationError, which a retrier
    naming it retries so the next attempt runs; a retrier naming another error leaves it fatal.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
    """
    sfn = ctx.client("stepfunctions", config=Config(read_timeout=75))
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-sfn-qe-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=_TRUST_DOC,
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_quiet_missing(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    act = sfn.create_activity(name=ctx.unique_name("sim2real-sfn-qe-"),
                              tags=[{"key": "sim2real", "value": CHECK}])["activityArn"]
    ctx.on_cleanup(_quiet_missing(lambda: sfn.delete_activity(activityArn=act),
                                  "ActivityDoesNotExist"))

    other = _new_machine(ctx, sfn, _definition(act, "States.Timeout"), role_arn)
    fatal, fatal_kinds = _settle(ctx, sfn, _start(ctx, sfn, other))
    got = (fatal["status"], fatal.get("error"))
    assert got == ("FAILED", _EVAL), (
        f"with a retrier naming States.Timeout the execution ended {got!r}, "
        f"expected ('FAILED', {_EVAL!r})"
    )
    assert "ActivityScheduled" not in fatal_kinds, (
        f"history {fatal_kinds!r} scheduled the activity though Arguments never evaluated"
    )

    named = _new_machine(ctx, sfn, _definition(act, _EVAL), role_arn)
    ex = _start(ctx, sfn, named)
    task = sfn.get_activity_task(activityArn=act, workerName="qe-worker")
    assert task.get("taskToken"), f"the retried attempt handed out no activity task: {task!r}"
    received = json.loads(task["input"])
    assert received == {"attempt": 1, "job": "batch-3"}, (
        f"the activity received {received!r}, expected the arguments of retry attempt 1"
    )
    sfn.send_task_success(taskToken=task["taskToken"], output=json.dumps({"rows": 9}))
    done, kinds = _settle(ctx, sfn, ex)
    assert done["status"] == "SUCCEEDED", (
        f"with a retrier naming {_EVAL} the execution ended {done['status']!r} "
        f"({done.get('error')!r})"
    )
    assert json.loads(done["output"]) == {"rows": 9}, (
        f"execution output was {done['output']!r}, expected the worker's result"
    )
    assert "ActivityScheduled" in kinds, (
        f"history {kinds!r} never scheduled the activity on the retried attempt"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
