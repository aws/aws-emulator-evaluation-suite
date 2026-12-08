"""update-maintenance-window-task-zero-max-concurrency-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-maintenance-window-task-zero-max-concurrency-rejected"
GROUP = "maintenance-windows"
SERVICES = ["ssm"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "ssm.amazonaws.com"}, "Action": "sts:AssumeRole"}
    ],
}
_COMMAND = {
    "schemaVersion": "2.2",
    "description": "Prints one fixed line.",
    "mainSteps": [
        {"action": "aws:runShellScript", "name": "say", "inputs": {"runCommand": ["echo window"]}}
    ],
}


def _code_and_message(call) -> tuple[str, str]:
    """The (Code, Message) pair ``call`` is refused with; returning normally fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"].get("Code", ""), exc.response["Error"].get("Message", "")
    raise AssertionError(f"the update was accepted when a refusal was expected: {answer!r}")


def _undo(delete, gone_code: str):
    """Run ``delete``; only the resource's own not-found code counts as already done."""

    def undo() -> None:
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != gone_code:
                raise

    return undo


def _settles(read, want, what: str, budget_s: float = 90.0) -> None:
    """Poll ``read()`` until it equals ``want``; raise quoting the last value when time runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if got == want:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: reads {got!r}, expected {want!r}")
        time.sleep(2)


def _limits(ssm, window_id: str, task_id: str) -> tuple[str, str]:
    """(MaxConcurrency, MaxErrors) of the registered task as GetMaintenanceWindowTask reports them."""
    got = ssm.get_maintenance_window_task(WindowId=window_id, WindowTaskId=task_id)
    return got.get("MaxConcurrency"), got.get("MaxErrors")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A window task's MaxConcurrency of 0 is refused on update and the task keeps its limits, while
    a MaxErrors of 0, which the same grammar allows, and a MaxConcurrency of 1 are both accepted.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_UpdateMaintenanceWindowTask.html
    """
    ssm = ctx.client("ssm")
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-mw-task-role-")
    document = ctx.unique_name("sim2real-mw-task-doc-")
    window_name = ctx.unique_name("sim2real-mw-task-")

    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Description="sim2real role a maintenance window task runs as",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    assert re.fullmatch(r"arn:aws[a-z-]*:iam::\d{12}:role/" + re.escape(role), role_arn), (
        f"CreateRole returned an Arn of unexpected shape (length {len(role_arn)})"
    )
    partition = role_arn.split(":")[1]

    ssm.create_document(
        Name=document,
        Content=json.dumps(_COMMAND),
        DocumentType="Command",
        DocumentFormat="JSON",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_undo(lambda: ssm.delete_document(Name=document), "InvalidDocument"))

    send_command = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": "ssm:SendCommand",
            "Resource": [
                f"arn:{partition}:ssm:{ctx.region}:{ctx.account}:document/{document}",
                f"arn:{partition}:ec2:{ctx.region}:{ctx.account}:instance/*",
            ],
        }],
    }
    iam.put_role_policy(RoleName=role, PolicyName="send-command", PolicyDocument=json.dumps(send_command))
    ctx.on_cleanup(_undo(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="send-command"), "NoSuchEntity"
    ))

    window_id = ssm.create_maintenance_window(
        Name=window_name,
        Schedule="cron(0 4 ? * SUN *)",
        Duration=2,
        Cutoff=1,
        AllowUnassociatedTargets=False,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["WindowId"]
    ctx.on_cleanup(_undo(lambda: ssm.delete_maintenance_window(WindowId=window_id), "DoesNotExistException"))
    assert re.fullmatch(r"mw-[0-9a-f]{17}", window_id), (
        f"CreateMaintenanceWindow returned a WindowId of unexpected shape (length {len(window_id)})"
    )
    # Disabled so the window never opens while the check runs.
    ssm.update_maintenance_window(WindowId=window_id, Enabled=False)

    target_id = ssm.register_target_with_maintenance_window(
        WindowId=window_id,
        ResourceType="INSTANCE",
        Targets=[{"Key": "tag:sim2real-fleet", "Values": [window_name]}],
    )["WindowTargetId"]
    assert re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", target_id), (
        f"RegisterTargetWithMaintenanceWindow returned a WindowTargetId of unexpected shape ({len(target_id)})"
    )
    task_id = ssm.register_task_with_maintenance_window(
        WindowId=window_id,
        Targets=[{"Key": "WindowTargetIds", "Values": [target_id]}],
        TaskArn=document,
        TaskType="RUN_COMMAND",
        ServiceRoleArn=role_arn,
        MaxConcurrency="2",
        MaxErrors="1",
        Priority=1,
    )["WindowTaskId"]
    # Deleting the window removes its task and target; the explicit deregister keeps teardown ordered.
    ctx.on_cleanup(_undo(
        lambda: ssm.deregister_task_from_maintenance_window(WindowId=window_id, WindowTaskId=task_id),
        "DoesNotExistException",
    ))
    assert re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", task_id), (
        f"RegisterTaskWithMaintenanceWindow returned a WindowTaskId of unexpected shape ({len(task_id)})"
    )
    _settles(lambda: _limits(ssm, window_id, task_id), ("2", "1"), "the new task's (MaxConcurrency, MaxErrors)")

    # The refusal names the member but not the value sent.
    got = _code_and_message(lambda: ssm.update_maintenance_window_task(
        WindowId=window_id, WindowTaskId=task_id, MaxConcurrency="0"
    ))
    assert got == (
        "ValidationException",
        "1 validation error detected: Value at 'maxConcurrency' failed to satisfy constraint: "
        "Member must satisfy regular expression pattern: ^([1-9][0-9]*|[1-9][0-9]%|[1-9]%|100%)$",
    ), f"a MaxConcurrency of 0 gave {got!r}"
    _settles(
        lambda: _limits(ssm, window_id, task_id), ("2", "1"),
        "after the refused update, (MaxConcurrency, MaxErrors)",
    )

    # Zero is legal for MaxErrors, the neighbouring limit, and one is the smallest MaxConcurrency.
    ssm.update_maintenance_window_task(WindowId=window_id, WindowTaskId=task_id, MaxErrors="0")
    _settles(lambda: _limits(ssm, window_id, task_id), ("2", "0"), "after MaxErrors 0, (MaxConcurrency, MaxErrors)")
    ssm.update_maintenance_window_task(WindowId=window_id, WindowTaskId=task_id, MaxConcurrency="1")
    _settles(
        lambda: _limits(ssm, window_id, task_id), ("1", "0"), "after MaxConcurrency 1, (MaxConcurrency, MaxErrors)"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
