"""redrive-after-definition-update-reruns-the-original-definition."""
from __future__ import annotations

import json
import re
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "redrive-after-definition-update-reruns-the-original-definition"
GROUP = "update_versioning"
SERVICES = ["stepfunctions"]

_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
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


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """A failed run redriven after UpdateStateMachine still runs the definition it started with,
    while a new execution of the same state machine runs the updated one.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/redrive-executions.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions", config=Config(read_timeout=75))

    role_name = ctx.unique_name("sim2real-rdv-role-")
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

    activity_name = ctx.unique_name("sim2real-rdv-act-")
    activity_arn = sfn.create_activity(
        name=activity_name, tags=[{"key": "sim2real", "value": CHECK}]
    )["activityArn"]
    ctx.on_cleanup(_teardown(lambda: sfn.delete_activity(activityArn=activity_arn), "ActivityDoesNotExist"))
    assert re.fullmatch(rf"{states_arn}:activity:{re.escape(activity_name)}", activity_arn), (
        f"CreateActivity returned activity ARN {activity_arn!r}"
    )

    original = _definition(activity_arn, "original")
    machine_name = ctx.unique_name("sim2real-rdv-sm-")
    machine_arn = None
    for attempt in range(10):  # a new role is refused until IAM propagates it to the service
        try:
            machine_arn = sfn.create_state_machine(
                name=machine_name, definition=original, roleArn=role_arn, type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"], err.get("Message")) != ("AccessDeniedException", _ASSUME_REFUSED) or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: _delete_machine(sfn, machine_arn), "StateMachineDoesNotExist"))
    assert re.fullmatch(rf"{states_arn}:stateMachine:{re.escape(machine_name)}", machine_arn), (
        f"CreateStateMachine returned state machine ARN {machine_arn!r}"
    )

    run_name = ctx.unique_name("first-")
    run_arn = sfn.start_execution(
        stateMachineArn=machine_arn, name=run_name, input=json.dumps({"order": 7})
    )["executionArn"]
    ctx.on_cleanup(_teardown(lambda: _stop_if_running(sfn, run_arn), "ExecutionDoesNotExist"))
    assert re.fullmatch(
        rf"{states_arn}:execution:{re.escape(machine_name)}:{re.escape(run_name)}", run_arn
    ), f"StartExecution returned execution ARN {run_arn!r}"

    failing = _take_task(ctx, sfn, activity_arn)
    assert json.loads(failing["input"]) == {"order": 7}, f"the activity got input {failing['input']!r}"
    sfn.send_task_failure(taskToken=failing["taskToken"], error="Worker.Refused", cause="first attempt")
    failed = _settle(ctx, sfn, run_arn)
    assert (failed["status"], failed.get("error"), failed.get("redriveStatus")) == (
        "FAILED", "Worker.Refused", "REDRIVABLE"
    ), f"the first attempt ended {failed['status']!r} / {failed.get('error')!r} / {failed.get('redriveStatus')!r}"

    updated = _definition(activity_arn, "updated")
    sfn.update_state_machine(stateMachineArn=machine_arn, definition=updated)
    # DescribeStateMachine reads the update eventually; poll until it shows the new definition.
    deadline = time.monotonic() + 60
    while True:
        stored = sfn.describe_state_machine(stateMachineArn=machine_arn)["definition"]
        if json.loads(stored) == json.loads(updated) or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert json.loads(stored) == json.loads(updated), f"DescribeStateMachine still shows {stored!r}"

    sfn.redrive_execution(executionArn=run_arn)
    retried = _take_task(ctx, sfn, activity_arn)
    assert json.loads(retried["input"]) == {"order": 7}, (
        f"the redriven activity task got input {retried['input']!r}, not the original input"
    )
    sfn.send_task_success(taskToken=retried["taskToken"], output=json.dumps({"ok": True}))
    redriven = _settle(ctx, sfn, run_arn)
    assert (redriven["status"], redriven.get("redriveCount")) == ("SUCCEEDED", 1), (
        f"the redriven run ended {redriven['status']!r} with redriveCount {redriven.get('redriveCount')!r}"
    )
    assert json.loads(redriven["output"]) == {"order": 7, "work": {"ok": True}, "definition": "original"}, (
        f"the redriven run produced {redriven['output']!r}; it must finish on the original definition"
    )
    bound = sfn.describe_state_machine_for_execution(executionArn=run_arn)["definition"]
    assert json.loads(bound) == json.loads(original), (
        f"DescribeStateMachineForExecution of the redriven run shows {bound!r}"
    )

    # A new run is the control that the update landed; the update reaches StartExecution
    # eventually, so the new run is repeated until it reports the updated definition.
    labels = []
    for _ in range(6):
        fresh_arn = sfn.start_execution(stateMachineArn=machine_arn, input=json.dumps({"order": 8}))[
            "executionArn"
        ]
        ctx.on_cleanup(_teardown(lambda a=fresh_arn: _stop_if_running(sfn, a), "ExecutionDoesNotExist"))
        assert re.fullmatch(rf"{states_arn}:execution:{re.escape(machine_name)}:{_UUID}", fresh_arn), (
            f"StartExecution without a name returned execution ARN {fresh_arn!r}"
        )
        task = _take_task(ctx, sfn, activity_arn)
        sfn.send_task_success(taskToken=task["taskToken"], output=json.dumps({"ok": True}))
        fresh = _settle(ctx, sfn, fresh_arn)
        assert fresh["status"] == "SUCCEEDED", f"a new run ended {fresh['status']!r}: {fresh.get('cause')!r}"
        labels.append(json.loads(fresh["output"])["definition"])
        if labels[-1] == "updated":
            break
        time.sleep(2)
    assert labels[-1] == "updated", f"new runs after the update stamped {labels!r}, never 'updated'"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
