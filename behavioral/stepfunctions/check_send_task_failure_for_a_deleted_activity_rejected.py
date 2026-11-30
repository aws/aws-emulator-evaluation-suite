"""send-task-failure-for-a-deleted-activity-rejected."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "send-task-failure-for-a-deleted-activity-rejected"
GROUP = "activities"
SERVICES = ["stepfunctions"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "states.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}
# The task clock that ends the execution once the worker's report is refused.
_TASK_TIMEOUT_S = 20
_WORKER_ERROR = "Worker.Declined"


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


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _make_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-sfn-act-")
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _drop_machine(sfn, arn: str, budget_s: float = 50) -> None:
    """Delete the state machine and wait until it is gone, so its role outlives it."""
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + budget_s
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"the state machine was still present {budget_s} s after its delete")
        time.sleep(2)


def _make_machine(ctx, sfn, definition: dict, role_arn: str) -> str:
    name = ctx.unique_name("sim2real-sfn-act-")
    # A freshly created role can take a few seconds before Step Functions may assume it.
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name,
                definition=json.dumps(definition),
                roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(lambda: _drop_machine(sfn, arn))
    return arn


def _start(ctx, sfn, machine_arn: str, leg: str) -> str:
    arn = sfn.start_execution(stateMachineArn=machine_arn, input=json.dumps({"leg": leg}))[
        "executionArn"
    ]
    ctx.on_cleanup(
        _teardown(lambda: sfn.stop_execution(executionArn=arn), "ExecutionDoesNotExist")
    )
    return arn


def _claim(poller, activity_arn: str, worker: str) -> str:
    """The task token a worker receives once the started execution reaches the activity."""
    for _ in range(5):
        token = poller.get_activity_task(activityArn=activity_arn, workerName=worker).get(
            "taskToken"
        )
        if token:
            return token
    raise AssertionError("no activity task was handed out in five long polls")


def _settle(sfn, arn: str, budget_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"the execution was still RUNNING after {budget_s} s")
        time.sleep(2)


def _history(sfn, arn: str) -> list:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=arn)
    return [event for page in pages for event in page["events"]]


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """SendTaskFailure for a token whose activity was deleted is refused TaskDoesNotExist with the
    activity named, and the refused failure never reaches the execution, which only its own task
    timeout then ends; while the activity exists the same report fails the execution with it.

    Reference: https://docs.aws.amazon.com/step-functions/latest/apireference/API_SendTaskFailure.html
    """
    sfn = ctx.client("stepfunctions")
    poller = ctx.client("stepfunctions", config=Config(read_timeout=75))
    role_arn = _make_role(ctx)
    activity_arn = sfn.create_activity(
        name=ctx.unique_name("sim2real-sfn-act-"), tags=[{"key": "sim2real", "value": CHECK}]
    )["activityArn"]
    ctx.on_cleanup(
        _teardown(lambda: sfn.delete_activity(activityArn=activity_arn), "ActivityDoesNotExist")
    )
    definition = {
        "StartAt": "Work",
        "States": {
            "Work": {
                "Type": "Task",
                "Resource": activity_arn,
                "TimeoutSeconds": _TASK_TIMEOUT_S,
                "End": True,
            }
        },
    }
    machine_arn = _make_machine(ctx, sfn, definition, role_arn)

    # Positive control: while the activity exists, the worker's failure ends the execution.
    control_arn = _start(ctx, sfn, machine_arn, "control")
    token = _claim(poller, activity_arn, ctx.unique_name("sim2real-worker-"))
    sfn.send_task_failure(taskToken=token, error=_WORKER_ERROR, cause="control leg")
    control = _settle(sfn, control_arn, 60)
    assert (control["status"], control.get("error"), control.get("cause")) == (
        "FAILED", _WORKER_ERROR, "control leg"
    ), (
        f"the reported failure should have failed the control execution with {_WORKER_ERROR!r}; "
        f"got {control['status']!r} {control.get('error')!r} {control.get('cause')!r}"
    )

    subject_arn = _start(ctx, sfn, machine_arn, "subject")
    token = _claim(poller, activity_arn, ctx.unique_name("sim2real-worker-"))
    sfn.delete_activity(activityArn=activity_arn)

    code, message = _refusal(
        lambda: sfn.send_task_failure(taskToken=token, error=_WORKER_ERROR, cause="subject leg")
    )
    expected = ("TaskDoesNotExist", f"Activity Does Not Exist: '{activity_arn}'")
    assert (code, message) == expected, (
        f"SendTaskFailure for a token of a deleted activity answered {(code, message)!r}, "
        f"expected {expected!r}"
    )

    final = _settle(sfn, subject_arn, _TASK_TIMEOUT_S + 90)
    assert (final["status"], final.get("error")) == ("FAILED", "States.Timeout"), (
        "the refused report must leave the execution to its task timeout; it ended "
        f"{final['status']!r} with error {final.get('error')!r} cause {final.get('cause')!r}"
    )
    types = [e["type"] for e in _history(sfn, subject_arn)]
    assert "ActivityFailed" not in types and "ActivityTimedOut" in types, (
        f"the history should hold ActivityTimedOut and no ActivityFailed; it held {types!r}"
    )
    # Retire the machine inside the check's own budget; the cleanup then finds it gone.
    _drop_machine(sfn, machine_arn, budget_s=240)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
