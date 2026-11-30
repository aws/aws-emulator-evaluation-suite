"""retry-on-states-timeout-reruns-an-abandoned-activity-until-success."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "retry-on-states-timeout-reruns-an-abandoned-activity-until-success"
GROUP = "error-handling"
SERVICES = ["stepfunctions"]

_TIMEOUT_ERROR = "States.Timeout"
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
    name = ctx.unique_name("sim2real-sfn-tmo-")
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
    name = ctx.unique_name("sim2real-sfn-tmo-")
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


def _refusal(fn):
    """(code, message) of the error ``fn`` raises; a success is itself a failure."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _definition(activity_arn, retry_on):
    return {
        "StartAt": "Reserve",
        "States": {
            "Reserve": {
                "Type": "Task",
                "Resource": activity_arn,
                "TimeoutSeconds": 5,
                "Retry": [{"ErrorEquals": [retry_on], "IntervalSeconds": 1,
                           "MaxAttempts": 1, "BackoffRate": 1.0}],
                "End": True,
            }
        },
    }


# timing:real-time — workflow: 5 s https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data", "timing:real-time")
def run(ctx) -> None:
    """A Retry naming States.Timeout re-runs an activity attempt that outlived TimeoutSeconds, the
    stale token is refused and the retry's answer ends the execution; a States.TaskFailed retrier
    does not match the timeout, so the same abandoned attempt fails the execution.
    """
    sfn = ctx.client("stepfunctions")
    role_arn = _execution_role(ctx)
    machines: list[str] = []
    ctx.on_cleanup(lambda: _await_removal(sfn, machines))
    activity_arn = sfn.create_activity(
        name=ctx.unique_name("sim2real-sfn-tmo-"), tags=[{"key": "sim2real", "value": CHECK}]
    )["activityArn"]
    ctx.on_cleanup(lambda: _gone(lambda: sfn.delete_activity(activityArn=activity_arn),
                                 "ActivityDoesNotExist"))

    retrying = _machine(ctx, sfn, _definition(activity_arn, _TIMEOUT_ERROR), role_arn, machines)
    booking = {"booking": "t-42"}
    exec_arn = _start(ctx, sfn, retrying, booking)

    # The first attempt is claimed and never answered, so its TimeoutSeconds runs out.
    abandoned = _claim(ctx, sfn, activity_arn)
    retried = _claim(ctx, sfn, activity_arn)
    assert json.loads(retried["input"]) == booking, (
        f"the retried attempt got input {retried['input']!r}, expected {booking!r}"
    )
    code, message = _refusal(lambda: sfn.send_task_success(
        taskToken=abandoned["taskToken"], output=json.dumps({"late": True})))
    assert code == "TaskTimedOut", f"answering the timed-out attempt's token gave {code!r}"
    assert message == f"Task Timed Out: '{activity_arn}'", (
        f"the stale-token refusal said {message!r}"
    )
    result = {"booking": "t-42", "confirmed": True}
    sfn.send_task_success(taskToken=retried["taskToken"], output=json.dumps(result))

    done = _settle(ctx, sfn, exec_arn)
    assert done["status"] == "SUCCEEDED", (
        f"after the timed-out attempt was retried the execution ended {done['status']!r}: "
        f"{done.get('error')!r} / {done.get('cause')!r}"
    )
    assert json.loads(done["output"]) == result, (
        f"the output was {done['output']!r}; the late answer to the stale token must not count"
    )
    history = _events(sfn, exec_arn)
    kinds = [e["type"] for e in history]
    assert kinds.count("ActivityScheduled") == 2, f"expected two attempts, history was {kinds!r}"
    timed_out = [e["activityTimedOutEventDetails"].get("error")
                 for e in history if e["type"] == "ActivityTimedOut"]
    assert timed_out == [_TIMEOUT_ERROR], f"ActivityTimedOut events carried errors {timed_out!r}"
    assert kinds.count("ActivitySucceeded") == 1, f"history was {kinds!r}"

    # The neighbour: States.TaskFailed matches every error name except States.Timeout.
    task_failed = _machine(
        ctx, sfn, _definition(activity_arn, "States.TaskFailed"), role_arn, machines
    )
    other_arn = _start(ctx, sfn, task_failed, {"booking": "t-43"})
    _claim(ctx, sfn, activity_arn)
    ended = _settle(ctx, sfn, other_arn)
    assert ended["status"] == "FAILED", (
        f"a States.TaskFailed retrier must not absorb a timeout; the execution ended "
        f"{ended['status']!r}"
    )
    assert ended.get("error") == _TIMEOUT_ERROR, (
        f"the failed execution reported error {ended.get('error')!r}, expected {_TIMEOUT_ERROR!r}"
    )
    other_kinds = [e["type"] for e in _events(sfn, other_arn)]
    assert other_kinds.count("ActivityScheduled") == 1, (
        f"the timeout was retried by a States.TaskFailed retrier; history was {other_kinds!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
