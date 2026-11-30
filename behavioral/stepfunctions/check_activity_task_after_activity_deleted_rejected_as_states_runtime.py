"""activity-task-after-activity-deleted-rejected-as-states-runtime."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "activity-task-after-activity-deleted-rejected-as-states-runtime"
GROUP = "activity-task"
SERVICES = ["stepfunctions"]


def _teardown(undo, *gone_codes: str):
    """Run ``undo``; only the resource's own not-found codes count as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone_codes:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """(code, message) of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


def _bounded(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return time.monotonic() + (cap_s if left is None else min(cap_s, max(left - 20, 5)))


def _terminal(ctx, sfn, arn: str) -> dict:
    """DescribeExecution once the execution has left RUNNING."""
    limit = _bounded(ctx, 90)
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > limit:
            raise AssertionError(f"execution still RUNNING: {desc!r}")
        time.sleep(1)


def _event_types(sfn, arn: str) -> list:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=arn)
    return [event["type"] for page in pages for event in page["events"]]


def _claim_task(ctx, worker, activity_arn: str) -> dict:
    """Long-poll GetActivityTask until it hands out a task token."""
    limit = _bounded(ctx, 150)
    while True:
        task = worker.get_activity_task(activityArn=activity_arn, workerName="sim2real-worker")
        if task.get("taskToken"):
            return task
        if time.monotonic() > limit:
            raise AssertionError("GetActivityTask returned no task for a scheduled activity")


def _end_machine(sfn, arn: str) -> None:
    """Stop any running execution of the state machine, then delete it."""
    pages = sfn.get_paginator("list_executions").paginate(stateMachineArn=arn,
                                                           statusFilter="RUNNING")
    for page in pages:
        for execution in page["executions"]:
            sfn.stop_execution(executionArn=execution["executionArn"])
    sfn.delete_state_machine(stateMachineArn=arn)


def _deleted_message(ctx, sfn, arn: str) -> str:
    """Poll DescribeStateMachine until the deleted machine answers not-found."""
    limit = _bounded(ctx, 180)
    while True:
        try:
            desc = sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return exc.response["Error"].get("Message")
            raise
        if time.monotonic() > limit:
            raise AssertionError(f"state machine still {desc['status']!r} after its delete")
        time.sleep(2)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Once its activity is deleted, an activity Task fails with States.Runtime naming the
    activity, without ActivityScheduled or ActivityScheduleFailed; before, a worker completes it.
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    # GetActivityTask holds the connection open for up to 60 s.
    worker = ctx.client("stepfunctions", config=Config(read_timeout=75))

    activity_arn = sfn.create_activity(
        name=ctx.unique_name("sim2real-behav-sfn-ada-"),
        tags=[{"key": "sim2real", "value": CHECK}],
    )["activityArn"]
    ctx.on_cleanup(_teardown(lambda: sfn.delete_activity(activityArn=activity_arn),
                             "ActivityDoesNotExist"))

    role = ctx.unique_name("sim2real-behav-sfn-ada-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    definition = {
        "StartAt": "Work",
        "States": {"Work": {"Type": "Task", "Resource": activity_arn, "TimeoutSeconds": 120,
                            "End": True}},
    }
    pause = 1.0
    for attempt in range(10):
        try:
            machine_arn = sfn.create_state_machine(
                name=ctx.unique_name("sim2real-behav-sfn-ada-"), definition=json.dumps(definition),
                roleArn=role_arn, tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # A new role is refused until IAM has propagated it to Step Functions.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    ctx.on_cleanup(_teardown(lambda: _end_machine(sfn, machine_arn), "StateMachineDoesNotExist"))

    # Positive control: a worker claims the scheduled task and completes it.
    first = sfn.start_execution(stateMachineArn=machine_arn, input=json.dumps({"job": 1}))
    task = _claim_task(ctx, worker, activity_arn)
    assert json.loads(task["input"]) == {"job": 1}, f"activity task input was {task['input']!r}"
    sfn.send_task_success(taskToken=task["taskToken"], output=json.dumps({"done": 1}))
    first_desc = _terminal(ctx, sfn, first["executionArn"])
    assert first_desc["status"] == "SUCCEEDED", f"control execution ended {first_desc!r}"
    assert json.loads(first_desc["output"]) == {"done": 1}, (
        f"control output was {first_desc.get('output')!r}")
    first_kinds = _event_types(sfn, first["executionArn"])
    for kind in ("ActivityScheduled", "ActivityStarted", "ActivitySucceeded"):
        assert kind in first_kinds, f"{kind} missing from control history {first_kinds!r}"

    sfn.delete_activity(activityArn=activity_arn)
    code, message = _refusal(lambda: sfn.describe_activity(activityArn=activity_arn))
    assert (code, message) == ("ActivityDoesNotExist", f"Activity Does Not Exist: '{activity_arn}'"), (
        f"DescribeActivity on the deleted activity answered {(code, message)!r}")

    second = sfn.start_execution(stateMachineArn=machine_arn, input=json.dumps({"job": 2}))
    second_desc = _terminal(ctx, sfn, second["executionArn"])
    assert second_desc["status"] == "FAILED", f"execution after the delete ended {second_desc!r}"
    assert second_desc.get("error") == "States.Runtime", (
        f"execution error was {second_desc.get('error')!r}, expected States.Runtime")
    assert activity_arn in second_desc.get("cause", ""), (
        f"execution cause does not name the deleted activity: {second_desc.get('cause')!r}")

    kinds = _event_types(sfn, second["executionArn"])
    assert kinds == ["ExecutionStarted", "TaskStateEntered", "ExecutionFailed"], (
        f"history after the delete was {kinds!r}")
    assert not [k for k in kinds if k.startswith("Activity")], (
        f"activity events recorded for a deleted activity: {kinds!r}")

    sfn.delete_state_machine(stateMachineArn=machine_arn)
    gone = _deleted_message(ctx, sfn, machine_arn)
    assert gone == f"State Machine Does Not Exist: '{machine_arn}'", (
        f"DescribeStateMachine after the delete answered {gone!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
