"""retry-on-states-taskfailed-reruns-a-worker-failure-until-success."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "retry-on-states-taskfailed-reruns-a-worker-failure-until-success"
GROUP = "error-handling"
SERVICES = ["stepfunctions"]

_WORKER_ERROR = "Worker.Flaky"
_WORKER_CAUSE = "the first attempt could not reach its store"
_TERMINAL = {"SUCCEEDED", "FAILED", "TIMED_OUT", "ABORTED"}
#: A deleted state machine is still described for a minute or two before it is removed.
_REMOVAL_WAIT_S = 300
#: GetActivityTask long-polls for up to a minute per call.
_TASK_WAIT_S = 150
_RUN_WAIT_S = 90


def _gone(fn, *codes):
    """Run a delete; only the resource's own not-found codes count as already gone."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in codes:
            raise


def _seconds(ctx, wanted):
    left = ctx.time_left()
    return wanted if left is None else max(1.0, min(wanted, left - 10.0))


def _execution_role(ctx):
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-sfn-retry-")
    doc = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(doc),
        Description="sim2real activity-only workflow role",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _gone(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _await_removal(sfn, arns):
    """Wait until every deleted state machine stops being described, so the role outlives them."""
    deadline = time.monotonic() + _REMOVAL_WAIT_S
    pending = list(arns)
    delay = 2.0
    while pending:
        still = []
        for arn in pending:
            try:
                sfn.describe_state_machine(stateMachineArn=arn)
                still.append(arn)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
                    raise
        pending = still
        if not pending:
            return
        if time.monotonic() > deadline:
            raise AssertionError(
                f"{len(pending)} state machine(s) still described {_REMOVAL_WAIT_S} s after delete"
            )
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)


def _machine(ctx, sfn, definition, role_arn, created):
    """CreateStateMachine, retried while the new role is not yet assumable."""
    name = ctx.unique_name("sim2real-sfn-retry-")
    delay = 1.0
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 8.0)
            continue
        created.append(arn)
        ctx.on_cleanup(_teardown_machine(sfn, arn))
        return arn
    raise AssertionError("unreachable")


def _teardown_machine(sfn, arn):
    return lambda: _gone(lambda: sfn.delete_state_machine(stateMachineArn=arn),
                         "StateMachineDoesNotExist")


def _halt(sfn, exec_arn):
    try:
        status = sfn.describe_execution(executionArn=exec_arn)["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ExecutionDoesNotExist":
            return
        raise
    if status == "RUNNING":
        sfn.stop_execution(executionArn=exec_arn, error="Cleanup", cause="check finished")


def _start(ctx, sfn, machine_arn, payload):
    exec_arn = sfn.start_execution(
        stateMachineArn=machine_arn, name=ctx.unique_name("sim2real-run-"),
        input=json.dumps(payload),
    )["executionArn"]
    ctx.on_cleanup(lambda e=exec_arn: _halt(sfn, e))
    return exec_arn


def _claim(ctx, sfn, activity_arn):
    """Long-poll GetActivityTask until it hands out a task."""
    deadline = time.monotonic() + _seconds(ctx, _TASK_WAIT_S)
    while time.monotonic() < deadline:
        task = sfn.get_activity_task(activityArn=activity_arn, workerName="sim2real-worker")
        if task.get("taskToken"):
            return task
    raise AssertionError(f"no activity task was handed to the worker within {_TASK_WAIT_S} s")


def _settle(ctx, sfn, exec_arn):
    deadline = time.monotonic() + _seconds(ctx, _RUN_WAIT_S)
    while True:
        desc = sfn.describe_execution(executionArn=exec_arn)
        if desc["status"] in _TERMINAL:
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still {desc['status']!r} after {_RUN_WAIT_S} s")
        time.sleep(1)


def _events(sfn, exec_arn):
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=exec_arn)
    return [e for page in pages for e in page["events"]]


def _definition(activity_arn, retry_on):
    return {
        "StartAt": "Fulfil",
        "States": {
            "Fulfil": {
                "Type": "Task",
                "Resource": activity_arn,
                "TimeoutSeconds": 120,
                "Retry": [{"ErrorEquals": [retry_on], "IntervalSeconds": 1,
                           "MaxAttempts": 1, "BackoffRate": 1.0}],
                "End": True,
            }
        },
    }


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A Retry naming States.TaskFailed re-runs an activity its worker failed with its own error
    name, and the second attempt's result ends the execution; a retrier naming only
    States.Timeout does not match that error, so the same failure ends the execution FAILED.
    """
    sfn = ctx.client("stepfunctions")
    role_arn = _execution_role(ctx)
    machines: list[str] = []
    ctx.on_cleanup(lambda: _await_removal(sfn, machines))
    activity_arn = sfn.create_activity(
        name=ctx.unique_name("sim2real-sfn-retry-"), tags=[{"key": "sim2real", "value": CHECK}]
    )["activityArn"]
    ctx.on_cleanup(lambda: _gone(lambda: sfn.delete_activity(activityArn=activity_arn),
                                 "ActivityDoesNotExist"))

    retrying = _machine(
        ctx, sfn, _definition(activity_arn, "States.TaskFailed"), role_arn, machines
    )
    order = {"order": "a-17", "lines": 3}
    exec_arn = _start(ctx, sfn, retrying, order)

    first = _claim(ctx, sfn, activity_arn)
    assert json.loads(first["input"]) == order, f"first attempt got input {first['input']!r}"
    sfn.send_task_failure(taskToken=first["taskToken"], error=_WORKER_ERROR, cause=_WORKER_CAUSE)

    second = _claim(ctx, sfn, activity_arn)
    assert json.loads(second["input"]) == order, (
        f"the retried attempt got input {second['input']!r}, expected the original {order!r}"
    )
    result = {"handled": "a-17", "attempt": 2}
    sfn.send_task_success(taskToken=second["taskToken"], output=json.dumps(result))

    done = _settle(ctx, sfn, exec_arn)
    assert done["status"] == "SUCCEEDED", (
        f"after the retry succeeded the execution ended {done['status']!r}: "
        f"{done.get('error')!r} / {done.get('cause')!r}"
    )
    assert json.loads(done["output"]) == result, f"execution output was {done['output']!r}"

    history = _events(sfn, exec_arn)
    kinds = [e["type"] for e in history]
    assert kinds.count("ActivityScheduled") == 2, (
        f"expected the activity scheduled twice (attempt and retry), history was {kinds!r}"
    )
    failed = [e["activityFailedEventDetails"] for e in history if e["type"] == "ActivityFailed"]
    assert [(f.get("error"), f.get("cause")) for f in failed] == [(_WORKER_ERROR, _WORKER_CAUSE)], (
        f"ActivityFailed events carried {failed!r}, expected one with the worker's error and cause"
    )
    assert kinds.count("ActivitySucceeded") == 1, f"history was {kinds!r}"

    # The neighbour: a retrier naming States.Timeout does not match a worker-reported error.
    timeout_only = _machine(
        ctx, sfn, _definition(activity_arn, "States.Timeout"), role_arn, machines
    )
    other_arn = _start(ctx, sfn, timeout_only, {"order": "a-18", "lines": 1})
    only = _claim(ctx, sfn, activity_arn)
    sfn.send_task_failure(taskToken=only["taskToken"], error=_WORKER_ERROR, cause=_WORKER_CAUSE)

    ended = _settle(ctx, sfn, other_arn)
    assert ended["status"] == "FAILED", (
        f"a States.Timeout retrier must not absorb {_WORKER_ERROR!r}; the execution ended "
        f"{ended['status']!r}"
    )
    assert (ended.get("error"), ended.get("cause")) == (_WORKER_ERROR, _WORKER_CAUSE), (
        f"the failed execution reported {ended.get('error')!r} / {ended.get('cause')!r}"
    )
    other_kinds = [e["type"] for e in _events(sfn, other_arn)]
    assert other_kinds.count("ActivityScheduled") == 1, (
        f"the unmatched error was retried anyway; history was {other_kinds!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
