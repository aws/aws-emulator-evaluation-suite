"""start-execution-on-a-deleted-version-rejected-while-its-failed-run-still-redrives."""
from __future__ import annotations

import json
import re
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-execution-on-a-deleted-version-rejected-while-its-failed-run-still-redrives"
GROUP = "update_versioning"
SERVICES = ["stepfunctions"]

_ASSUME_REFUSED = (
    "Neither the global service principal states.amazonaws.com, nor the regional one is "
    "authorized to assume the provided role."
)


def _definition(activity_arn: str, label: str) -> str:
    """An activity task followed by a Pass that stamps ``label`` on the output."""
    return json.dumps(
        {
            "StartAt": "Work",
            "States": {
                "Work": {"Type": "Task", "Resource": activity_arn, "ResultPath": "$.work", "Next": "Stamp"},
                "Stamp": {"Type": "Pass", "Result": label, "ResultPath": "$.definition", "End": True},
            },
        }
    )


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _stop_if_running(sfn, arn: str) -> None:
    if sfn.describe_execution(executionArn=arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=arn)


def _delete_machine(sfn, arn: str) -> None:
    """Delete the state machine and wait until it is gone, so its role and activity outlive it."""
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + 240
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine still present 240 s after its delete: {arn!r}")
        time.sleep(2)


def _take_task(ctx, sfn, activity_arn: str) -> dict:
    """Long-poll the activity until a task arrives; GetActivityTask answers empty after 60 s."""
    left = ctx.time_left()
    deadline = time.monotonic() + (120.0 if left is None else max(5.0, min(120.0, left - 60)))
    while True:
        task = sfn.get_activity_task(activityArn=activity_arn, workerName="sim2real-worker")
        if task.get("taskToken"):
            return task
        if time.monotonic() > deadline:
            raise AssertionError("no activity task was handed out within the poll window")


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _settle(ctx, sfn, arn: str) -> dict:
    left = ctx.time_left()
    deadline = time.monotonic() + (90.0 if left is None else max(5.0, min(90.0, left - 30)))
    while True:
        described = sfn.describe_execution(executionArn=arn)
        if described["status"] != "RUNNING":
            return described
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING after its poll window: {described!r}")
        time.sleep(1)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """Once a version is deleted, StartExecution on it is refused StateMachineDoesNotExist, yet a
    failed run of that version still redrives and finishes on the deleted version's definition.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/redrive-executions.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions", config=Config(read_timeout=75))

    role_name = ctx.unique_name("sim2real-rdd-role-")
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(role_name)}", role_arn), (
        f"CreateRole returned role ARN {role_arn!r}"
    )
    states_arn = rf"arn:[^:]+:states:{re.escape(ctx.region)}:{ctx.account}"

    activity_name = ctx.unique_name("sim2real-rdd-act-")
    activity_arn = sfn.create_activity(
        name=activity_name, tags=[{"key": "sim2real", "value": CHECK}]
    )["activityArn"]
    ctx.on_cleanup(_teardown(lambda: sfn.delete_activity(activityArn=activity_arn), "ActivityDoesNotExist"))
    assert re.fullmatch(rf"{states_arn}:activity:{re.escape(activity_name)}", activity_arn), (
        f"CreateActivity returned activity ARN {activity_arn!r}"
    )

    machine_name = ctx.unique_name("sim2real-rdd-sm-")
    created = None
    for attempt in range(10):  # a new role is refused until IAM propagates it to the service
        try:
            created = sfn.create_state_machine(
                name=machine_name, definition=_definition(activity_arn, "one"),
                roleArn=role_arn, type="STANDARD", publish=True,
                tags=[{"key": "sim2real", "value": CHECK}],
            )
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"], err.get("Message")) != ("AccessDeniedException", _ASSUME_REFUSED) or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    machine_arn = created["stateMachineArn"]
    ctx.on_cleanup(_teardown(lambda: _delete_machine(sfn, machine_arn), "StateMachineDoesNotExist"))
    machine_form = rf"{states_arn}:stateMachine:{re.escape(machine_name)}"
    assert re.fullmatch(machine_form, machine_arn), (
        f"CreateStateMachine returned state machine ARN {machine_arn!r}"
    )
    version_one = created["stateMachineVersionArn"]
    version_two = sfn.update_state_machine(
        stateMachineArn=machine_arn, definition=_definition(activity_arn, "two"), publish=True
    )["stateMachineVersionArn"]
    assert re.fullmatch(rf"{machine_form}:1", version_one) and re.fullmatch(rf"{machine_form}:2", version_two), (
        f"the published versions are {version_one!r} and {version_two!r}"
    )

    run_name = ctx.unique_name("v1-")
    run_arn = sfn.start_execution(stateMachineArn=version_one, name=run_name, input="{}")[
        "executionArn"
    ]
    ctx.on_cleanup(_teardown(lambda: _stop_if_running(sfn, run_arn), "ExecutionDoesNotExist"))
    assert re.fullmatch(
        rf"{states_arn}:execution:{re.escape(machine_name)}:{re.escape(run_name)}", run_arn
    ), f"StartExecution on version 1 returned execution ARN {run_arn!r}"
    task = _take_task(ctx, sfn, activity_arn)
    sfn.send_task_failure(taskToken=task["taskToken"], error="Worker.Refused", cause="first attempt")
    failed = _settle(ctx, sfn, run_arn)
    assert (failed["status"], failed.get("redriveStatus"), failed.get("stateMachineVersionArn")) == (
        "FAILED", "REDRIVABLE", version_one
    ), f"the run of version 1 ended {failed!r}"

    sfn.delete_state_machine_version(stateMachineVersionArn=version_one)
    refused_name = ctx.unique_name("after-delete-")
    expected = ("StateMachineDoesNotExist", f"State Machine Version Does Not Exist: '{version_one}'")
    # The deletion is read back first: poll DescribeStateMachine on the version until it is gone.
    deadline = time.monotonic() + 60
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=version_one)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
                raise
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"version 1 still describes 60 s after its delete: {version_one!r}")
        time.sleep(2)

    def start_on_deleted():
        started = sfn.start_execution(stateMachineArn=version_one, name=refused_name, input="{}")
        ctx.on_cleanup(_teardown(lambda a=started["executionArn"]: _stop_if_running(sfn, a),
                                 "ExecutionDoesNotExist"))
        return started

    refused = _refusal(start_on_deleted)
    assert refused == expected, f"StartExecution on the deleted version 1 gave {refused!r}"
    listed = {
        e["name"]
        for page in sfn.get_paginator("list_executions").paginate(stateMachineArn=machine_arn)
        for e in page["executions"]
    }
    assert refused_name not in listed and failed["name"] in listed, (
        f"the machine lists executions {sorted(listed)!r}; the refused start must not appear"
    )

    sfn.redrive_execution(executionArn=run_arn)
    retried = _take_task(ctx, sfn, activity_arn)
    sfn.send_task_success(taskToken=retried["taskToken"], output=json.dumps({"ok": True}))
    redriven = _settle(ctx, sfn, run_arn)
    assert (redriven["status"], redriven.get("redriveCount"), redriven.get("stateMachineVersionArn")) == (
        "SUCCEEDED", 1, version_one
    ), (
        f"the redriven run ended {redriven['status']!r}, redriveCount {redriven.get('redriveCount')!r}, "
        f"version {redriven.get('stateMachineVersionArn')!r}"
    )
    assert json.loads(redriven["output"]) == {"work": {"ok": True}, "definition": "one"}, (
        f"the redriven run produced {redriven['output']!r}; it must finish on version 1's definition"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
