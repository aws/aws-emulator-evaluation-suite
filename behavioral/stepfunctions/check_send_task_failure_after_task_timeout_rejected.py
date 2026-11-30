"""send-task-failure-after-task-timeout-rejected."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "send-task-failure-after-task-timeout-rejected"
GROUP = "error_handling"
SERVICES = ["stepfunctions", "iam"]

_ERROR = "Label.PrinterJam"
_CAUSE = "the label printer reported a paper jam"
_PARCEL = {"parcelId": "pc-9031"}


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
    name = ctx.unique_name("sim2real-sfn-late-role-")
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
    name = ctx.unique_name("sim2real-sfn-late-sm-")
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


def _history(sfn, execution_arn: str) -> list[dict]:
    return sfn.get_execution_history(executionArn=execution_arn, maxResults=200)["events"]


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """Once a Task's TimeoutSeconds has raised States.Timeout, SendTaskFailure on its token is
    refused with TaskTimedOut and changes nothing, while a failure sent in time is caught.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
    Reference: https://docs.aws.amazon.com/step-functions/latest/apireference/API_SendTaskFailure.html
    """
    sfn = ctx.client("stepfunctions")
    worker = ctx.client("stepfunctions", config=Config(read_timeout=75))
    iam = ctx.client("iam")

    activity = sfn.create_activity(name=ctx.unique_name("sim2real-sfn-late-act-"),
                                   tags=[{"key": "sim2real", "value": CHECK}])["activityArn"]
    ctx.on_cleanup(_teardown(lambda: sfn.delete_activity(activityArn=activity),
                             "ActivityDoesNotExist"))
    role_arn = _execution_role(ctx, iam)
    definition = {
        "StartAt": "Label",
        "States": {
            "Label": {
                "Type": "Task",
                "Resource": activity,
                "TimeoutSeconds": 3,
                "Catch": [
                    {"ErrorEquals": ["States.Timeout"], "ResultPath": "$.fault",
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

    def start() -> str:
        arn = sfn.start_execution(stateMachineArn=machine,
                                  input=json.dumps(_PARCEL))["executionArn"]
        ctx.on_cleanup(_teardown(lambda a=arn: _stop_if_running(sfn, a), "ExecutionDoesNotExist"))
        return arn

    def take() -> str:
        task = worker.get_activity_task(activityArn=activity, workerName="sim2real-labeller")
        assert task.get("taskToken"), f"no task was handed to the worker: {task!r}"
        return task["taskToken"]

    control = start()
    sfn.send_task_failure(taskToken=take(), error=_ERROR, cause=_CAUSE)
    in_time = _await_end(ctx, sfn, control)
    assert in_time["status"] == "SUCCEEDED", f"control run ended {in_time['status']!r}"
    assert json.loads(in_time["output"]) == {
        **_PARCEL, "fault": {"Error": _ERROR, "Cause": _CAUSE}, "route": "task-failed",
    }, f"a failure sent in time must be caught as reported; got {in_time['output']!r}"
    recorded = [e.get("activityFailedEventDetails") for e in _history(sfn, control)
                if e["type"] == "ActivityFailed"]
    assert recorded == [{"error": _ERROR, "cause": _CAUSE}], (
        f"an accepted failure must be recorded once with its error and cause; got {recorded!r}"
    )

    late = start()
    token = take()
    timed_out = _await_end(ctx, sfn, late)
    caught = {**_PARCEL, "fault": {"Error": "States.Timeout", "Cause": ""}, "route": "timeout"}
    assert timed_out["status"] == "SUCCEEDED", f"timeout run ended {timed_out['status']!r}"
    assert json.loads(timed_out["output"]) == caught, (
        f"the unanswered task must be caught as States.Timeout; got {timed_out['output']!r}"
    )

    code, message = _refusal(
        lambda: sfn.send_task_failure(taskToken=token, error=_ERROR, cause=_CAUSE))
    assert code == "TaskTimedOut", f"a failure sent after the timeout was refused as {code!r}"
    # Graded by its stable prefix and the quoted activity ARN it closes with.
    assert message.startswith("Task Timed Out: '") and message.endswith(f"{activity}'"), (
        f"the TaskTimedOut refusal must say the task timed out on the activity; got {message!r}"
    )

    after = sfn.describe_execution(executionArn=late)
    assert (after["status"], json.loads(after["output"])) == ("SUCCEEDED", caught), (
        f"the refused failure must leave the execution as the timeout left it; got "
        f"{after['status']!r} {after.get('output')!r}"
    )
    failed = [e for e in _history(sfn, late) if e["type"] == "ActivityFailed"]
    assert failed == [], f"the refused failure must not reach the history: {failed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
