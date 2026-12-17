"""parallel-catch-states-permissions-lowercase-branch-error-escapes-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "parallel-catch-states-permissions-lowercase-branch-error-escapes-rejected"
GROUP = "error-handling"
SERVICES = ["stepfunctions"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
_RESERVED = "States.Permissions"
_LOWERED = "states.permissions"
_CAUSE = "the archive store denied the write"
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _arn_form(ctx, resource: str, tail: str) -> str:
    """Full-match pattern for a Step Functions ``resource`` ARN in this account and Region."""
    return (rf"arn:[^:]+:states:{re.escape(ctx.region)}:{re.escape(ctx.account)}:"
            rf"{resource}:{tail}")


def _checked_token(task: dict) -> str:
    """Return the task token after checking it is a string of 1 to 2048 characters."""
    token = task["taskToken"]
    assert isinstance(token, str) and 1 <= len(token) <= 2048, (
        f"task token is a {type(token).__name__} of length {len(token) if token else 0}"
    )
    return token


def _guarded(undo, *gone_codes: str):
    """Cleanup that treats only the resource's own not-found codes as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _remove_machine(sfn, arn: str) -> None:
    """Delete the idle machine and wait until it reads DELETING or is gone, before its role goes."""
    sfn.delete_state_machine(stateMachineArn=arn)
    stop = time.monotonic() + 30
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn).get("status")
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if status == "DELETING":
            return
        if time.monotonic() > stop:
            raise AssertionError(f"state machine still reads {status!r} 30s after its delete")
        time.sleep(2)


def _definition(activity_arn: str) -> str:
    return json.dumps({
        "StartAt": "Archive",
        "States": {
            "Archive": {
                "Type": "Parallel",
                "Branches": [
                    {"StartAt": "Write", "States": {
                        "Write": {"Type": "Task", "Resource": activity_arn,
                                  "TimeoutSeconds": 240, "End": True}}},
                    {"StartAt": "Index", "States": {
                        "Index": {"Type": "Pass", "Result": "indexed", "End": True}}},
                ],
                "ResultPath": "$.parts",
                "Catch": [{"ErrorEquals": [_RESERVED], "ResultPath": "$.refusal",
                           "Next": "Refused"}],
                "End": True,
            },
            "Refused": {"Type": "Pass", "Result": "refused", "ResultPath": "$.route",
                        "End": True},
        },
    })


def _make_machine(sfn, name: str, definition: str, role_arn: str) -> str:
    """CreateStateMachine, retried with backoff while the new role cannot yet be assumed."""
    pause = 2.0
    for attempt in range(10):
        try:
            return sfn.create_state_machine(
                name=name, definition=definition, roleArn=role_arn, type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)
    raise AssertionError("unreachable")


def _take_task(worker, activity_arn: str) -> dict:
    """Long-poll the activity until it hands out a task."""
    for _ in range(4):
        task = worker.get_activity_task(activityArn=activity_arn, workerName="archive-worker")
        if task.get("taskToken"):
            return task
    raise AssertionError("no activity task was handed out after four long polls")


def _settled(ctx, sfn, execution_arn: str) -> dict:
    left = ctx.time_left()
    stop = time.monotonic() + (120.0 if left is None else max(5.0, min(120.0, left - 30.0)))
    while True:
        desc = sfn.describe_execution(executionArn=execution_arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > stop:
            raise AssertionError(f"execution still {desc['status']!r} at the deadline")
        time.sleep(1)


def _states_entered(sfn, execution_arn: str) -> list:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=execution_arn)
    return [e["stateEnteredEventDetails"]["name"] for page in pages for e in page["events"]
            if e["type"].endswith("StateEntered")]


def _fail_branch(ctx, sfn, worker, machine_arn, activity_arn, label: str, error: str) -> dict:
    """Run one execution whose branch worker reports ``error``; return its final description."""
    arn = sfn.start_execution(stateMachineArn=machine_arn,
                              input=json.dumps({"batch": label}))["executionArn"]
    machine = machine_arn.rsplit(":", 1)[-1]
    assert re.fullmatch(_arn_form(ctx, "execution", rf"{re.escape(machine)}:{_UUID}"), arn), (
        "StartExecution did not return an execution ARN under the started machine"
    )
    task = _take_task(worker, activity_arn)
    assert json.loads(task["input"]) == {"batch": label}, f"branch got {task['input']!r}"
    sfn.send_task_failure(taskToken=_checked_token(task), error=error, cause=_CAUSE)
    desc = _settled(ctx, sfn, arn)
    desc["entered"] = _states_entered(sfn, arn)
    return desc


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Error names match case-sensitively: a Parallel catcher naming States.Permissions takes that
    branch error but not states.permissions, which escapes it and fails the execution.
    """
    sfn = ctx.client("stepfunctions")
    worker = ctx.client("stepfunctions", config=Config(read_timeout=75))
    iam = ctx.client("iam")

    role = ctx.unique_name("sim2real-sfn-case-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_guarded(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[^:]+:iam::{re.escape(ctx.account)}:role/{re.escape(role)}",
                        role_arn), "CreateRole did not return the role ARN of the sent name"

    activity = ctx.unique_name("sim2real-sfn-case-act-")
    activity_arn = sfn.create_activity(
        name=activity, tags=[{"key": "sim2real", "value": CHECK}],
    )["activityArn"]
    ctx.on_cleanup(_guarded(lambda: sfn.delete_activity(activityArn=activity_arn),
                            "ActivityDoesNotExist"))
    assert re.fullmatch(_arn_form(ctx, "activity", re.escape(activity)), activity_arn), (
        "CreateActivity did not return the activity ARN of the sent name"
    )

    machine = ctx.unique_name("sim2real-sfn-case-sm-")
    machine_arn = _make_machine(sfn, machine, _definition(activity_arn), role_arn)
    ctx.on_cleanup(_guarded(lambda: _remove_machine(sfn, machine_arn),
                            "StateMachineDoesNotExist"))
    assert re.fullmatch(_arn_form(ctx, "stateMachine", re.escape(machine)), machine_arn), (
        "CreateStateMachine did not return the state machine ARN of the sent name"
    )

    # Control: the reserved name, spelled exactly, is caught.
    caught = _fail_branch(ctx, sfn, worker, machine_arn, activity_arn, "exact", _RESERVED)
    assert caught["status"] == "SUCCEEDED", (
        f"the exactly named error was not caught: {caught['status']!r}, "
        f"error {caught.get('error')!r}"
    )
    caught_out = json.loads(caught["output"])
    assert caught_out == {"batch": "exact", "route": "refused",
                          "refusal": {"Error": _RESERVED, "Cause": _CAUSE}}, (
        f"caught output was {caught_out!r}"
    )
    assert "Refused" in caught["entered"], f"caught run entered {caught['entered']!r}"

    # The same name in lower case matches no catcher: the Parallel fails the execution.
    escaped = _fail_branch(ctx, sfn, worker, machine_arn, activity_arn, "lowered", _LOWERED)
    assert escaped["status"] == "FAILED", (
        f"a lower-case error was caught by the States.Permissions catcher: "
        f"status {escaped['status']!r}, output {escaped.get('output')!r}"
    )
    assert (escaped.get("error"), escaped.get("cause")) == (_LOWERED, _CAUSE), (
        f"failed execution reported error {escaped.get('error')!r}, cause {escaped.get('cause')!r}"
    )
    assert "output" not in escaped, f"a failed execution carried output {escaped['output']!r}"
    assert "Refused" not in escaped["entered"], (
        f"the catcher's Next state was entered for the lower-case error: {escaped['entered']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
