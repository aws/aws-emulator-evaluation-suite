"""run-command-task-notification-without-its-own-role-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "run-command-task-notification-without-its-own-role-rejected"
GROUP = "maintenance-window-tasks"
SERVICES = ["sns", "ssm"]


def _teardown(undo, *not_found: str):
    """A cleanup for ``undo()`` that raises on anything but the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple[str, str]:
    """The ``(code, message)`` ``fn`` is refused with; an accepted call fails the check."""
    try:
        accepted = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call was accepted: {accepted!r}")


def _ssm_role(iam, name: str, inline: dict | None) -> str:
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "ssm.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    if inline:
        iam.put_role_policy(RoleName=name, PolicyName="notify", PolicyDocument=json.dumps(inline))
    return arn


def _remove_role(iam, name: str) -> None:
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _tasks(ssm, window_id: str) -> list:
    pager = ssm.get_paginator("describe_maintenance_window_tasks")
    return [t for page in pager.paginate(WindowId=window_id) for t in page["Tasks"]]


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """A Run Command window task with an SNS NotificationConfig is refused unless the command
    parameters name their own notification role; with it, that role is kept apart from the task's.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_MaintenanceWindowRunCommandParameters.html
    """
    ssm = ctx.client("ssm")
    sns = ctx.client("sns")
    iam = ctx.client("iam")

    topic_arn = sns.create_topic(
        Name=ctx.unique_name("sim2real-xsvc-cmdstatus-"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))

    publisher = ctx.unique_name("sim2real-xsvc-publisher-")
    publisher_arn = _ssm_role(iam, publisher, {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sns:Publish", "Resource": topic_arn}],
    })
    ctx.on_cleanup(_teardown(lambda: _remove_role(iam, publisher), "NoSuchEntity"))

    operator = ctx.unique_name("sim2real-xsvc-operator-")
    operator_arn = _ssm_role(iam, operator, None)
    ctx.on_cleanup(_teardown(lambda: _remove_role(iam, operator), "NoSuchEntity"))

    window_id = ssm.create_maintenance_window(
        Name=ctx.unique_name("sim2real-xsvc-patchwin-"),
        Schedule="cron(30 4 ? * SUN *)",
        Duration=2,
        Cutoff=1,
        AllowUnassociatedTargets=False,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["WindowId"]
    ctx.on_cleanup(
        _teardown(lambda: ssm.delete_maintenance_window(WindowId=window_id),
                  "DoesNotExistException")
    )
    target_id = ssm.register_target_with_maintenance_window(
        WindowId=window_id,
        ResourceType="INSTANCE",
        Targets=[{"Key": "tag:sim2real-fleet", "Values": [ctx.unique_name("web-")]}],
    )["WindowTargetId"]

    notify = {
        "NotificationArn": topic_arn,
        "NotificationEvents": ["Success", "Failed"],
        "NotificationType": "Invocation",
    }

    def register(command: dict) -> dict:
        return ssm.register_task_with_maintenance_window(
            WindowId=window_id,
            Targets=[{"Key": "WindowTargetIds", "Values": [target_id]}],
            TaskArn="AWS-RunShellScript",
            TaskType="RUN_COMMAND",
            ServiceRoleArn=operator_arn,
            Priority=2,
            MaxConcurrency="1",
            MaxErrors="0",
            TaskInvocationParameters={"RunCommand": command},
        )

    script = {"commands": ["uptime"]}
    got = _refused(lambda: register({"Parameters": script, "NotificationConfig": notify}))
    assert got == (
        "ValidationException",
        "ServiceRoleArn of RunCommandInvocationParameter is required if NotificationConfig is specified",
    ), f"a notification with no notification role answered {got!r}"
    assert _tasks(ssm, window_id) == [], "the refused task appears on the window"

    task_id = register(
        {"Parameters": script, "NotificationConfig": notify, "ServiceRoleArn": publisher_arn}
    )["WindowTaskId"]

    stored = ssm.get_maintenance_window_task(WindowId=window_id, WindowTaskId=task_id)
    command = stored["TaskInvocationParameters"]["RunCommand"]
    assert stored["ServiceRoleArn"] == operator_arn, (
        "the task's own role was not kept as the window task's ServiceRoleArn"
    )
    assert command.get("ServiceRoleArn") == publisher_arn, (
        "the notification role was not kept on the command parameters"
    )
    assert command.get("NotificationConfig") == notify, (
        f"stored notification config {command.get('NotificationConfig')!r} differs from {notify!r}"
    )
    listed = _tasks(ssm, window_id)
    assert [(t["WindowTaskId"], t.get("ServiceRoleArn")) for t in listed] == [
        (task_id, operator_arn)
    ], f"window lists {len(listed)} task(s); expected the accepted one under the task role"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
