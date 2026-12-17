"""task-retries-then-catches-activity-reported-lambda-service-exception-at-result-path."""
from __future__ import annotations

import json
import re
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "task-retries-then-catches-activity-reported-lambda-service-exception-at-result-path"
GROUP = "error-handling"
SERVICES = ["stepfunctions"]

_STATES_MAY_ASSUME = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})


def _flow(activity_arn: str) -> str:
    return json.dumps({
        "StartAt": "Charge",
        "States": {
            "Charge": {
                "Type": "Task",
                "Resource": activity_arn,
                "TimeoutSeconds": 90,
                "ResultPath": "$.charged",
                "Retry": [{"ErrorEquals": ["Lambda.ServiceException"], "IntervalSeconds": 1,
                           "MaxAttempts": 1, "BackoffRate": 1.0}],
                "Catch": [
                    {"ErrorEquals": ["Lambda.ServiceException"], "ResultPath": "$.serviceFault",
                     "Next": "ServiceDown"},
                    {"ErrorEquals": ["States.ALL"], "ResultPath": "$.otherFault",
                     "Next": "Elsewhere"},
                ],
                "End": True,
            },
            "ServiceDown": {"Type": "Pass", "Result": "service-down", "ResultPath": "$.handled",
                            "End": True},
            "Elsewhere": {"Type": "Pass", "Result": "elsewhere", "ResultPath": "$.handled",
                          "End": True},
        },
    })


def _arn_shaped(ctx, arn: str, kind: str, name: str) -> None:
    """Assert ``arn`` is the documented ARN of this account's ``kind`` resource ``name``."""
    pattern = rf"arn:aws[a-z-]*:states:{re.escape(ctx.region)}:{ctx.account}:{kind}:{re.escape(name)}"
    assert re.fullmatch(pattern, arn or ""), (
        f"the {kind} ARN was not arn:<partition>:states:<region>:<account>:{kind}:<name> "
        f"(length {len(arn or '')})"
    )


def _teardown(undo, *not_found: str):
    """A cleanup that returns on the resource's not-found codes and raises any other failure."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(20.0, min(cap_s, left - 60.0))


def _retire_machine(sfn, arn: str, budget_s: float) -> None:
    """Delete the machine and wait for not-found, so the activity and role it uses go after it."""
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
            raise AssertionError(f"state machine still readable {budget_s:.0f}s after delete")
        time.sleep(2)


def _next_token(sfn, activity_arn: str) -> str:
    for _ in range(3):
        token = sfn.get_activity_task(activityArn=activity_arn, workerName="payments").get(
            "taskToken")
        if token:
            return token
    raise AssertionError("the Task scheduled no attempt on the activity")


def _ended(sfn, ctx, execution_arn: str) -> dict:
    deadline = time.monotonic() + _budget(ctx, 120.0)
    while True:
        desc = sfn.describe_execution(executionArn=execution_arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError("execution still RUNNING at its deadline")
        time.sleep(1)


def _attempt_errors(sfn, execution_arn: str) -> tuple:
    """How many attempts the Task scheduled, and the error each failed attempt reported."""
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=execution_arn)
    events = [ev for page in pages for ev in page["events"]]
    scheduled = sum(1 for ev in events if ev["type"] == "ActivityScheduled")
    failed = [ev["activityFailedEventDetails"].get("error") for ev in events
              if ev["type"] == "ActivityFailed"]
    return scheduled, failed


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """An activity Task whose worker reports the error name Lambda.ServiceException is retried by
    the retrier naming it, then caught by the Catch naming it with the last attempt's Error and
    Cause at its ResultPath; a worker-reported sibling name is not retried and falls to States.ALL.
    """
    sfn = ctx.client("stepfunctions", config=Config(read_timeout=75))
    iam = ctx.client("iam")

    role = ctx.unique_name("sim2real-lse-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_STATES_MAY_ASSUME,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    activity_name = ctx.unique_name("sim2real-lse-")
    activity_arn = sfn.create_activity(
        name=activity_name, tags=[{"key": "sim2real", "value": CHECK}],
    )["activityArn"]
    ctx.on_cleanup(_teardown(lambda: sfn.delete_activity(activityArn=activity_arn),
                             "ActivityDoesNotExist"))
    _arn_shaped(ctx, activity_arn, "activity", activity_name)

    machine_name = ctx.unique_name("sim2real-lse-")
    machine = None
    for attempt in range(10):
        try:
            machine = sfn.create_state_machine(
                name=machine_name, roleArn=role_arn,
                definition=_flow(activity_arn), tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # IAM has not yet let the service principal assume the new role.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    ctx.on_cleanup(_teardown(lambda: _retire_machine(sfn, machine, 40.0),
                             "StateMachineDoesNotExist"))
    _arn_shaped(ctx, machine, "stateMachine", machine_name)

    retried = sfn.start_execution(stateMachineArn=machine, input=json.dumps({"invoice": "A-1"}))
    sfn.send_task_failure(taskToken=_next_token(sfn, activity_arn),
                          error="Lambda.ServiceException", cause="first attempt: backend 503")
    # The retrier's one retry schedules a second attempt on the same activity.
    sfn.send_task_failure(taskToken=_next_token(sfn, activity_arn),
                          error="Lambda.ServiceException", cause="second attempt: backend 503")
    caught = _ended(sfn, ctx, retried["executionArn"])
    assert caught["status"] == "SUCCEEDED", (
        f"the named catcher should absorb the exhausted retries; execution ended "
        f"{caught['status']!r} error={caught.get('error')!r}"
    )
    out = json.loads(caught["output"])
    assert out == {
        "invoice": "A-1",
        "serviceFault": {"Error": "Lambda.ServiceException",
                         "Cause": "second attempt: backend 503"},
        "handled": "service-down",
    }, f"the catcher should record the last attempt's Error and Cause at $.serviceFault: {out!r}"
    scheduled, failed = _attempt_errors(sfn, retried["executionArn"])
    assert (scheduled, failed) == (2, ["Lambda.ServiceException", "Lambda.ServiceException"]), (
        f"MaxAttempts 1 should give two attempts, both failing under the reported name; history "
        f"had {scheduled} scheduled and failures {failed!r}"
    )

    # Legal neighbour: a worker-reported sibling Lambda error name matches neither the retrier nor the named catcher.
    sibling = sfn.start_execution(stateMachineArn=machine, input=json.dumps({"invoice": "B-2"}))
    sfn.send_task_failure(taskToken=_next_token(sfn, activity_arn),
                          error="Lambda.SdkClientException", cause="client gave up")
    fell = _ended(sfn, ctx, sibling["executionArn"])
    assert fell["status"] == "SUCCEEDED", (
        f"States.ALL should take the sibling error; execution ended {fell['status']!r}"
    )
    out = json.loads(fell["output"])
    assert out == {
        "invoice": "B-2",
        "otherFault": {"Error": "Lambda.SdkClientException", "Cause": "client gave up"},
        "handled": "elsewhere",
    }, f"the sibling error should land at $.otherFault without a retry: {out!r}"
    scheduled, failed = _attempt_errors(sfn, sibling["executionArn"])
    assert (scheduled, failed) == (1, ["Lambda.SdkClientException"]), (
        f"an error no retrier names should get one attempt; history had {scheduled} scheduled "
        f"and failures {failed!r}"
    )

    _retire_machine(sfn, machine, _budget(ctx, 180.0))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
