"""redrive-after-alias-repoint-stays-on-the-original-version."""
from __future__ import annotations

import json
import re
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "redrive-after-alias-repoint-stays-on-the-original-version"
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
    """A failed run started through an alias, redriven after the alias moves to a newer version,
    keeps its alias and original version and finishes on that version's definition.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/redrive-executions.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions", config=Config(read_timeout=75))

    role_name = ctx.unique_name("sim2real-rda-role-")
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

    activity_name = ctx.unique_name("sim2real-rda-act-")
    activity_arn = sfn.create_activity(
        name=activity_name, tags=[{"key": "sim2real", "value": CHECK}]
    )["activityArn"]
    ctx.on_cleanup(_teardown(lambda: sfn.delete_activity(activityArn=activity_arn), "ActivityDoesNotExist"))
    assert re.fullmatch(rf"{states_arn}:activity:{re.escape(activity_name)}", activity_arn), (
        f"CreateActivity returned activity ARN {activity_arn!r}"
    )

    machine_name = ctx.unique_name("sim2real-rda-sm-")
    created = None
    for attempt in range(10):  # a new role is refused until IAM propagates it to the service
        try:
            created = sfn.create_state_machine(
                name=machine_name, definition=_definition(activity_arn, "first-version"),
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
    assert re.fullmatch(rf"{states_arn}:stateMachine:{re.escape(machine_name)}", machine_arn), (
        f"CreateStateMachine returned state machine ARN {machine_arn!r}"
    )
    first_version = created["stateMachineVersionArn"]
    assert first_version == f"{machine_arn}:1", f"the first published version is {first_version!r}"

    alias_arn = sfn.create_state_machine_alias(
        name="current", routingConfiguration=[{"stateMachineVersionArn": first_version, "weight": 100}]
    )["stateMachineAliasArn"]
    ctx.on_cleanup(_teardown(
        lambda: sfn.delete_state_machine_alias(stateMachineAliasArn=alias_arn), "ResourceNotFound"))
    assert re.fullmatch(rf"{states_arn}:stateMachine:{re.escape(machine_name)}:current", alias_arn), (
        f"CreateStateMachineAlias returned alias ARN {alias_arn!r}"
    )

    run_name = ctx.unique_name("first-")
    run_arn = sfn.start_execution(
        stateMachineArn=alias_arn, name=run_name, input=json.dumps({"order": 3})
    )["executionArn"]
    ctx.on_cleanup(_teardown(lambda: _stop_if_running(sfn, run_arn), "ExecutionDoesNotExist"))
    assert re.fullmatch(
        rf"{states_arn}:execution:{re.escape(machine_name)}:{re.escape(run_name)}", run_arn
    ), f"StartExecution through the alias returned execution ARN {run_arn!r}"
    failing = _take_task(ctx, sfn, activity_arn)
    sfn.send_task_failure(taskToken=failing["taskToken"], error="Worker.Refused", cause="first attempt")
    failed = _settle(ctx, sfn, run_arn)
    assert (failed["status"], failed.get("stateMachineVersionArn"), failed.get("stateMachineAliasArn")) == (
        "FAILED", first_version, alias_arn
    ), (
        f"the first attempt ended {failed['status']!r} on version {failed.get('stateMachineVersionArn')!r} "
        f"through alias {failed.get('stateMachineAliasArn')!r}"
    )

    second_version = sfn.update_state_machine(
        stateMachineArn=machine_arn, definition=_definition(activity_arn, "second-version"), publish=True
    )["stateMachineVersionArn"]
    assert second_version == f"{machine_arn}:2", f"the second published version is {second_version!r}"
    sfn.update_state_machine_alias(
        stateMachineAliasArn=alias_arn,
        routingConfiguration=[{"stateMachineVersionArn": second_version, "weight": 100}],
    )
    # DescribeStateMachineAlias also reads the update eventually; poll until it shows version 2.
    deadline = time.monotonic() + 60
    while True:
        routing = sfn.describe_state_machine_alias(stateMachineAliasArn=alias_arn)["routingConfiguration"]
        pairs = [(r["stateMachineVersionArn"], r["weight"]) for r in routing]
        if pairs == [(second_version, 100)] or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert pairs == [(second_version, 100)], f"the alias still routes {pairs!r} 60 s after the update"

    sfn.redrive_execution(executionArn=run_arn)
    retried = _take_task(ctx, sfn, activity_arn)
    sfn.send_task_success(taskToken=retried["taskToken"], output=json.dumps({"ok": True}))
    redriven = _settle(ctx, sfn, run_arn)
    assert (redriven["status"], redriven.get("redriveCount")) == ("SUCCEEDED", 1), (
        f"the redriven run ended {redriven['status']!r} with redriveCount {redriven.get('redriveCount')!r}"
    )
    assert (redriven.get("stateMachineVersionArn"), redriven.get("stateMachineAliasArn")) == (
        first_version, alias_arn
    ), (
        f"the redriven run reports version {redriven.get('stateMachineVersionArn')!r} and alias "
        f"{redriven.get('stateMachineAliasArn')!r}; it must keep version 1 and the alias"
    )
    assert json.loads(redriven["output"]) == {"order": 3, "work": {"ok": True}, "definition": "first-version"}, (
        f"the redriven run produced {redriven['output']!r}; it must finish on version 1's definition"
    )

    # A new run through the alias is the control that the repoint landed; alias updates reach
    # StartExecution eventually, so the new run is repeated until it resolves to version 2.
    resolved = []
    for _ in range(6):
        fresh_arn = sfn.start_execution(stateMachineArn=alias_arn, input=json.dumps({"order": 4}))[
            "executionArn"
        ]
        ctx.on_cleanup(_teardown(lambda a=fresh_arn: _stop_if_running(sfn, a), "ExecutionDoesNotExist"))
        assert re.fullmatch(rf"{states_arn}:execution:{re.escape(machine_name)}:{_UUID}", fresh_arn), (
            f"StartExecution through the alias without a name returned execution ARN {fresh_arn!r}"
        )
        task = _take_task(ctx, sfn, activity_arn)
        sfn.send_task_success(taskToken=task["taskToken"], output=json.dumps({"ok": True}))
        fresh = _settle(ctx, sfn, fresh_arn)
        assert fresh["status"] == "SUCCEEDED", f"a new run ended {fresh['status']!r}: {fresh.get('cause')!r}"
        resolved.append((fresh.get("stateMachineVersionArn"), json.loads(fresh["output"])["definition"]))
        if resolved[-1] == (second_version, "second-version"):
            break
        time.sleep(2)
    assert resolved[-1] == (second_version, "second-version"), (
        f"new runs through the alias resolved to {resolved!r}, never version 2"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
