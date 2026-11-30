"""activity-worker-states-no-choice-matched-error-caught-by-task-catch."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "activity-worker-states-no-choice-matched-error-caught-by-task-catch"
GROUP = "error-handling"
SERVICES = ["stepfunctions"]

_STATES_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _delete_and_wait(sfn, arn: str, budget_s: float) -> None:
    """Delete the machine, then read it until it is gone so the role is removed after it."""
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
            raise AssertionError(f"state machine not gone {budget_s:.0f}s after its delete")
        time.sleep(2)


def _finished(sfn, ctx, arn: str) -> dict:
    """The execution's description once it is no longer RUNNING."""
    deadline = time.monotonic() + max(15.0, min(120.0, _time_left(ctx) - 60.0))
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError("execution did not finish before its deadline")
        time.sleep(1)


def _take_task(sfn, activity_arn: str) -> str:
    """The token of the next task the activity hands a worker."""
    for _ in range(3):
        token = sfn.get_activity_task(activityArn=activity_arn, workerName="w1").get("taskToken")
        if token:
            return token
    raise AssertionError("the execution never scheduled a task on the activity")


def _task_failed_errors(sfn, arn: str) -> list:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=arn)
    return [ev["activityFailedEventDetails"].get("error") for page in pages
            for ev in page["events"] if ev["type"] == "ActivityFailed"]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Task's Catch naming States.NoChoiceMatched takes an activity failure reported under that
    name, recording Error and Cause at its ResultPath; a failure under a near name passes that
    catcher by and lands in States.ALL.
    """
    sfn = ctx.client("stepfunctions", config=Config(read_timeout=75))
    iam = ctx.client("iam")

    role_name = ctx.unique_name("sim2real-ncm-")
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(_STATES_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    activity_arn = sfn.create_activity(
        name=ctx.unique_name("sim2real-ncm-"), tags=[{"key": "sim2real", "value": CHECK}]
    )["activityArn"]
    ctx.on_cleanup(_teardown(lambda: sfn.delete_activity(activityArn=activity_arn),
                             "ActivityDoesNotExist"))

    definition = {
        "StartAt": "Work",
        "States": {
            "Work": {
                "Type": "Task",
                "Resource": activity_arn,
                "TimeoutSeconds": 60,
                "ResultPath": "$.result",
                "Catch": [
                    {"ErrorEquals": ["States.NoChoiceMatched"], "ResultPath": "$.unmatched",
                     "Next": "Unmatched"},
                    {"ErrorEquals": ["States.ALL"], "ResultPath": "$.fallback",
                     "Next": "Fallback"},
                ],
                "End": True,
            },
            "Unmatched": {"Type": "Pass", "Result": "unmatched", "ResultPath": "$.route",
                          "End": True},
            "Fallback": {"Type": "Pass", "Result": "fallback", "ResultPath": "$.route",
                         "End": True},
        },
    }
    machine = None
    for attempt in range(10):
        try:
            machine = sfn.create_state_machine(
                name=ctx.unique_name("sim2real-ncm-"), roleArn=role_arn,
                definition=json.dumps(definition), tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # A new role is briefly not assumable by the service principal.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    ctx.on_cleanup(_teardown(lambda: _delete_and_wait(sfn, machine, 40.0),
                             "StateMachineDoesNotExist"))

    named = sfn.start_execution(stateMachineArn=machine, input=json.dumps({"order": 7}))
    sfn.send_task_failure(taskToken=_take_task(sfn, activity_arn),
                          error="States.NoChoiceMatched", cause="no route for order 7")
    caught = _finished(sfn, ctx, named["executionArn"])
    assert caught["status"] == "SUCCEEDED", (
        f"the caught failure should end the execution SUCCEEDED, got {caught['status']!r} "
        f"error={caught.get('error')!r}"
    )
    out = json.loads(caught["output"])
    assert out == {
        "order": 7,
        "unmatched": {"Error": "States.NoChoiceMatched", "Cause": "no route for order 7"},
        "route": "unmatched",
    }, f"the named catcher should record Error and Cause at $.unmatched, output was {out!r}"
    errors = _task_failed_errors(sfn, named["executionArn"])
    assert errors == ["States.NoChoiceMatched"], (
        f"history should show one ActivityFailed under the reported name, got {errors!r}"
    )

    # Legal neighbour: the same name under a custom prefix is not matched by the named catcher.
    near = sfn.start_execution(stateMachineArn=machine, input=json.dumps({"order": 8}))
    sfn.send_task_failure(taskToken=_take_task(sfn, activity_arn),
                          error="Orders.NoChoiceMatched", cause="no route for order 8")
    fell = _finished(sfn, ctx, near["executionArn"])
    assert fell["status"] == "SUCCEEDED", (
        f"States.ALL should take the near name, execution ended {fell['status']!r}"
    )
    out = json.loads(fell["output"])
    assert out == {
        "order": 8,
        "fallback": {"Error": "Orders.NoChoiceMatched", "Cause": "no route for order 8"},
        "route": "fallback",
    }, f"the near name should land in the States.ALL catcher, output was {out!r}"

    _delete_and_wait(sfn, machine, max(30.0, min(240.0, _time_left(ctx) - 60.0)))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
