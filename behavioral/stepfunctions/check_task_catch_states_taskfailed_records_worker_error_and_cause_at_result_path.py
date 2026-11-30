"""task-catch-states-taskfailed-records-worker-error-and-cause-at-result-path."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "task-catch-states-taskfailed-records-worker-error-and-cause-at-result-path"
GROUP = "error_handling"
SERVICES = ["stepfunctions", "iam"]

_ERROR = "Inventory.Shortfall"
_CAUSE = "two units requested, none left in the bin"
_ORDER = {"orderId": "ord-417", "units": 2}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _bounded(ctx, want_s: float) -> float:
    left = ctx.time_left()
    return want_s if left is None else max(5.0, min(want_s, left - 20.0))


def _execution_role(ctx, iam) -> str:
    """A role Step Functions may assume; an activity Task needs no permissions of its own."""
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    name = ctx.unique_name("sim2real-sfn-tf-role-")
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _delete_machine_and_wait(ctx, sfn, arn: str) -> None:
    """Delete, then wait until the machine has left ACTIVE so its role outlives its use."""
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + _bounded(ctx, 40.0)
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if status == "DELETING":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"the state machine was still {status!r} after its delete")
        time.sleep(2)


def _create_machine(ctx, sfn, role_arn: str, definition: dict) -> str:
    name = ctx.unique_name("sim2real-sfn-tf-sm-")
    # A role made moments ago may not be assumable yet: CreateStateMachine answers AccessDenied.
    for attempt in range(8):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: _delete_machine_and_wait(ctx, sfn, arn),
                             "StateMachineDoesNotExist"))
    return arn


def _stop_if_running(sfn, execution_arn: str) -> None:
    if sfn.describe_execution(executionArn=execution_arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=execution_arn)


def _await_end(ctx, sfn, execution_arn: str) -> dict:
    deadline = time.monotonic() + _bounded(ctx, 90.0)
    while True:
        desc = sfn.describe_execution(executionArn=execution_arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING at its deadline: {desc['status']!r}")
        time.sleep(1)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A worker's SendTaskFailure is caught by a Catch naming States.TaskFailed, not by a
    States.Timeout catcher listed first, and its Error and Cause land at the catcher's ResultPath.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
    """
    sfn = ctx.client("stepfunctions")
    worker = ctx.client("stepfunctions", config=Config(read_timeout=75))
    iam = ctx.client("iam")

    activity = sfn.create_activity(name=ctx.unique_name("sim2real-sfn-tf-act-"),
                                   tags=[{"key": "sim2real", "value": CHECK}])["activityArn"]
    ctx.on_cleanup(_teardown(lambda: sfn.delete_activity(activityArn=activity),
                             "ActivityDoesNotExist"))
    role_arn = _execution_role(ctx, iam)
    definition = {
        "StartAt": "Reserve",
        "States": {
            "Reserve": {
                "Type": "Task",
                "Resource": activity,
                "TimeoutSeconds": 120,
                "Catch": [
                    {"ErrorEquals": ["States.Timeout"], "ResultPath": "$.lateness",
                     "Next": "TimeoutRoute"},
                    {"ErrorEquals": ["States.TaskFailed"], "ResultPath": "$.fault",
                     "Next": "FailureRoute"},
                ],
                "End": True,
            },
            "TimeoutRoute": {"Type": "Pass", "Result": "timeout", "ResultPath": "$.route",
                             "End": True},
            "FailureRoute": {"Type": "Pass", "Result": "task-failed", "ResultPath": "$.route",
                             "End": True},
        },
    }
    machine = _create_machine(ctx, sfn, role_arn, definition)

    execution = sfn.start_execution(stateMachineArn=machine,
                                    input=json.dumps(_ORDER))["executionArn"]
    ctx.on_cleanup(_teardown(lambda: _stop_if_running(sfn, execution), "ExecutionDoesNotExist"))

    task = worker.get_activity_task(activityArn=activity, workerName="sim2real-reserver")
    assert task.get("taskToken"), f"no task was handed to the worker: {task!r}"
    assert json.loads(task["input"]) == _ORDER, f"worker received input {task['input']!r}"
    sfn.send_task_failure(taskToken=task["taskToken"], error=_ERROR, cause=_CAUSE)

    done = _await_end(ctx, sfn, execution)
    assert done["status"] == "SUCCEEDED", (
        f"a caught task failure must let the execution succeed; got {done['status']!r} "
        f"error={done.get('error')!r} cause={done.get('cause')!r}"
    )
    output = json.loads(done["output"])
    expected = {**_ORDER, "fault": {"Error": _ERROR, "Cause": _CAUSE}, "route": "task-failed"}
    assert output == expected, (
        f"States.TaskFailed must catch the worker's error and keep the input beside the error "
        f"output at $.fault; expected {expected!r}, got {output!r}"
    )

    events = sfn.get_execution_history(executionArn=execution, maxResults=200)["events"]
    failed = [e["activityFailedEventDetails"] for e in events if e["type"] == "ActivityFailed"]
    assert failed == [{"error": _ERROR, "cause": _CAUSE}], (
        f"history must hold one ActivityFailed carrying the worker's error and cause: {failed!r}"
    )
    timed_out = [e for e in events if e["type"] == "ActivityTimedOut"]
    assert timed_out == [], f"no timeout may be recorded for a failed task: {timed_out!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
