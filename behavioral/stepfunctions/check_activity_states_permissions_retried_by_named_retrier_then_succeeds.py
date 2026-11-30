"""activity-states-permissions-retried-by-named-retrier-then-succeeds."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "activity-states-permissions-retried-by-named-retrier-then-succeeds"
GROUP = "activities"
SERVICES = ["stepfunctions"]

_ERROR = "States.Permissions"
_CAUSE = "worker lacked access to the ledger on its first attempt"
# A deleted state machine reads DELETING for a while before it is gone.
_DELETE_WAIT_S = 360.0


def _remaining(ctx, reserve_s: float, floor_s: float) -> float:
    """How long a wait may last: the runner's time left less a reserve, at least the floor."""
    left = ctx.time_left()
    left = 240.0 if left is None else left
    return max(floor_s, left - reserve_s)


def _guarded(fn, *absent: str):
    """Teardown wrapper: the listed not-found codes mean done, anything else propagates."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent:
                raise

    return call


def _halt(sfn, arn: str) -> None:
    if sfn.describe_execution(executionArn=arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=arn)


def _drop_machine(ctx, sfn, arn: str) -> None:
    """Delete one state machine and poll until DescribeStateMachine no longer finds it."""
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + min(_DELETE_WAIT_S, _remaining(ctx, 5.0, 10.0))
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("the deleted state machine was still describable")
        time.sleep(2)


def _poll_task(ctx, sfn, activity_arn: str) -> dict:
    deadline = time.monotonic() + _remaining(ctx, 60.0, 20.0)
    while True:
        task = sfn.get_activity_task(activityArn=activity_arn, workerName="ledger-worker")
        if task.get("taskToken"):
            return task
        if time.monotonic() > deadline:
            raise AssertionError("no activity task was handed out while the execution ran")


def _final(ctx, sfn, arn: str) -> dict:
    deadline = time.monotonic() + _remaining(ctx, 30.0, 15.0)
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError("the execution did not reach a terminal status in time")
        time.sleep(1)


def _event_types(sfn, arn: str) -> list:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=arn)
    return [event for page in pages for event in page["events"]]


def _machine(ctx, sfn, role_arn: str, activity_arn: str, retry_on: str) -> str:
    definition = {
        "StartAt": "Post",
        "States": {
            "Post": {
                "Type": "Task",
                "Resource": activity_arn,
                "TimeoutSeconds": 240,
                "Retry": [{"ErrorEquals": [retry_on], "IntervalSeconds": 1, "MaxAttempts": 2,
                           "BackoffRate": 1.0}],
                "End": True,
            }
        },
    }
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=ctx.unique_name("sim2real-perm-sm-"), definition=json.dumps(definition),
                roleArn=role_arn, tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # The role was created moments ago; Step Functions cannot assume it until it propagates.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_guarded(lambda a=arn: _drop_machine(ctx, sfn, a), "StateMachineDoesNotExist"))
    return arn


def _start(ctx, sfn, sm_arn: str, entry: str) -> str:
    arn = sfn.start_execution(stateMachineArn=sm_arn, input=json.dumps({"entry": entry}))["executionArn"]
    ctx.on_cleanup(_guarded(lambda a=arn: _halt(sfn, a), "ExecutionDoesNotExist"))
    return arn


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Task failing with States.Permissions is retried by a retrier naming it and then succeeds;
    a retrier naming only another error leaves the same failure to end the execution.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
    """
    sfn = ctx.client("stepfunctions", config=Config(read_timeout=75))
    iam = ctx.client("iam")

    activity_arn = sfn.create_activity(
        name=ctx.unique_name("sim2real-perm-act-"), tags=[{"key": "sim2real", "value": CHECK}]
    )["activityArn"]
    ctx.on_cleanup(_guarded(lambda: sfn.delete_activity(activityArn=activity_arn),
                            "ActivityDoesNotExist"))

    role_name = ctx.unique_name("sim2real-perm-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_guarded(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    named = _machine(ctx, sfn, role_arn, activity_arn, _ERROR)
    other = _machine(ctx, sfn, role_arn, activity_arn, "States.Timeout")

    entry = ctx.unique_name("entry-")
    arn = _start(ctx, sfn, named, entry)
    first = _poll_task(ctx, sfn, activity_arn)
    sfn.send_task_failure(taskToken=first["taskToken"], error=_ERROR, cause=_CAUSE)
    second = _poll_task(ctx, sfn, activity_arn)
    assert second["taskToken"] != first["taskToken"], "the retried attempt reused the failed token"
    assert json.loads(second["input"]) == {"entry": entry}, (
        f"the retried attempt carried input {second['input']!r}, expected the original entry"
    )
    sfn.send_task_success(taskToken=second["taskToken"], output=json.dumps({"posted": entry}))
    desc = _final(ctx, sfn, arn)
    assert desc["status"] == "SUCCEEDED", (
        f"after a retried {_ERROR} the execution ended {desc['status']!r} ({desc.get('error')!r})"
    )
    assert json.loads(desc["output"]) == {"posted": entry}, (
        f"the execution output was {desc.get('output')!r}, expected the second attempt's result"
    )
    events = _event_types(sfn, arn)
    scheduled = [e for e in events if e["type"] == "ActivityScheduled"]
    failed = [e["activityFailedEventDetails"] for e in events if e["type"] == "ActivityFailed"]
    assert len(scheduled) == 2, f"expected the first attempt and one retry, history shows {len(scheduled)}"
    assert failed == [{"error": _ERROR, "cause": _CAUSE}], f"ActivityFailed events were {failed!r}"

    # The neighbour: the same failure meets a retrier for another error and is not retried.
    entry2 = ctx.unique_name("entry-")
    arn2 = _start(ctx, sfn, other, entry2)
    only = _poll_task(ctx, sfn, activity_arn)
    sfn.send_task_failure(taskToken=only["taskToken"], error=_ERROR, cause=_CAUSE)
    desc2 = _final(ctx, sfn, arn2)
    assert (desc2["status"], desc2.get("error"), desc2.get("cause")) == ("FAILED", _ERROR, _CAUSE), (
        f"with no retrier naming {_ERROR} the execution must fail with it; got "
        f"{(desc2['status'], desc2.get('error'), desc2.get('cause'))!r}"
    )
    scheduled2 = [e for e in _event_types(sfn, arn2) if e["type"] == "ActivityScheduled"]
    assert len(scheduled2) == 1, f"the unmatched failure was retried: {len(scheduled2)} attempts"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
