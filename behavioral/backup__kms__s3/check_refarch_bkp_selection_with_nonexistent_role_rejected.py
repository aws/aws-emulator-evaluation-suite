"""refarch-bkp-selection-with-nonexistent-role-rejected."""

from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "refarch-bkp-selection-with-nonexistent-role-rejected"
GROUP = "server-side"
SERVICES = ["backup", "iam"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A backup selection whose IamRoleArn names a role that does not exist is rejected
    InvalidParameterValueException and leaves the plan with no selection, while the identical
    selection with a real backup-trusting role then succeeds.
    """
    backup = ctx.client("backup")
    account = ctx.client("sts").get_caller_identity()["Account"]

    vault = _create_vault(ctx)
    plan_id = _create_plan(ctx, vault)
    tag_condition = [{
        "ConditionType": "STRINGEQUALS",
        "ConditionKey": "daily-backup",
        "ConditionValue": "true",
    }]

    absent_role = f"arn:aws:iam::{account}:role/{ctx.unique_name('sim2real-bkp-norole-')}"
    code, message = _error_code_and_message(lambda: backup.create_backup_selection(
        BackupPlanId=plan_id,
        BackupSelection={
            "SelectionName": "TagSelection",
            "IamRoleArn": absent_role,
            "ListOfTags": tag_condition,
        },
    ))
    expected_message = "IAM Role cannot be assumed by AWS Backup"
    assert (code, message) == ("InvalidParameterValueException", expected_message), (
        f"a selection naming the nonexistent role {absent_role!r} must be rejected "
        f'("InvalidParameterValueException", {expected_message!r}), got {(code, message)!r}'
    )

    # the effect is ABSENT: no selection was created
    listed = _list_all_selections(backup, plan_id)
    assert listed == [], (
        f"the rejected selection must leave the plan with none; ListBackupSelections returned "
        f"{[s.get('SelectionName') for s in listed]!r}"
    )

    # positive control, same file: identical selection, real role
    role_arn = _create_backup_role(ctx)
    selection_id = _create_selection(ctx, plan_id, {
        "SelectionName": "TagSelection",
        "IamRoleArn": role_arn,
        "ListOfTags": tag_condition,
    })
    now = _list_all_selections(backup, plan_id)
    assert [s["SelectionId"] for s in now] == [selection_id], (
        f"the control selection must be the plan's only one; got "
        f"{[s.get('SelectionId') for s in now]!r}"
    )
    got = backup.get_backup_selection(BackupPlanId=plan_id, SelectionId=selection_id)
    assert got["BackupSelection"]["IamRoleArn"] == role_arn, (
        f"the accepted selection reports role {got['BackupSelection']['IamRoleArn']!r}, declared "
        f"{role_arn!r}"
    )


# ===== helpers =====
def _error_code_and_message(fn) -> tuple[str, str]:
    """The (code, message) fn() raises; raises if the call unexpectedly SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        error = exc.response["Error"]
        return error["Code"], error.get("Message")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _list_all_selections(backup, plan_id: str) -> list[dict]:
    out: list[dict] = []
    if backup.can_paginate("list_backup_selections"):
        for page in backup.get_paginator("list_backup_selections").paginate(BackupPlanId=plan_id):
            out.extend(page.get("BackupSelectionsList") or [])
        return out
    token = None
    while True:
        kw = {"BackupPlanId": plan_id}
        if token:
            kw["NextToken"] = token
        resp = backup.list_backup_selections(**kw)
        out.extend(resp.get("BackupSelectionsList") or [])
        token = resp.get("NextToken")
        if not token:
            return out


def _create_vault(ctx) -> str:
    backup = ctx.client("backup")
    name = ctx.unique_name("sim2real-bkp-vault-")
    backup.create_backup_vault(BackupVaultName=name, BackupVaultTags={"sim2real": "refarch-bkp"})
    ctx.on_cleanup(lambda: backup.delete_backup_vault(BackupVaultName=name))
    return name


def _create_plan(ctx, vault: str) -> str:
    backup = ctx.client("backup")
    plan_id = backup.create_backup_plan(
        BackupPlan={
            "BackupPlanName": ctx.unique_name("sim2real-bkp-plan-"),
            "Rules": [{
                "RuleName": ctx.unique_name("sim2real-bkp-rule-"),
                "TargetBackupVaultName": vault,
                "ScheduleExpression": "cron(0 0 * * ? *)",
                "Lifecycle": {"DeleteAfterDays": 35},
            }],
        },
        BackupPlanTags={"sim2real": "refarch-bkp"},
    )["BackupPlanId"]
    ctx.on_cleanup(lambda: backup.delete_backup_plan(BackupPlanId=plan_id))
    return plan_id


def _create_selection(ctx, plan_id: str, selection: dict) -> str:
    """Create the selection, retrying while the fresh role propagates (IAM exposes no condition to
    poll, so the bounded retry at first use IS the barrier)."""
    from botocore.exceptions import ClientError

    backup = ctx.client("backup")
    last = None
    timeout_s = 60.0
    left = ctx.time_left()
    if left is not None:
        timeout_s = min(timeout_s, left)
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            sid = backup.create_backup_selection(
                BackupPlanId=plan_id, BackupSelection=selection
            )["SelectionId"]
            ctx.on_cleanup(
                lambda: backup.delete_backup_selection(BackupPlanId=plan_id, SelectionId=sid)
            )
            return sid
        except ClientError as exc:  # noqa: PERF203 - the retry IS the barrier
            code = exc.response["Error"]["Code"]
            last = f"{code}: {exc.response['Error'].get('Message')}"
            if code not in ("AccessDeniedException", "InvalidParameterValueException"):
                raise
            time.sleep(2)
    raise AssertionError(f"CreateBackupSelection never succeeded for a valid role: {last}")


def _create_backup_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-bkp-role-")
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"Service": "backup.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }],
        }),
        Description="sim2real refarch-bkp AWS Backup service role",
        Tags=[{"Key": "sim2real", "Value": "refarch-bkp"}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=name))
    # BOTH are needed and the split is not obvious: a TAG-based selection is refused
    # "IAM Role is not authorized to call tag:GetResources" with only the S3 policy attached, and
    # AWSBackupServiceRolePolicyForBackup is the one that carries that permission.
    policies = (
        "arn:aws:iam::aws:policy/service-role/AWSBackupServiceRolePolicyForBackup",
        "arn:aws:iam::aws:policy/AWSBackupServiceRolePolicyForS3Backup",
    )
    for policy in policies:
        iam.attach_role_policy(RoleName=name, PolicyArn=policy)
        ctx.on_cleanup(lambda p=policy: iam.detach_role_policy(RoleName=name, PolicyArn=p))
    # no settle sleep: the bounded retry at the role's FIRST USE is the propagation barrier
    return arn


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
