"""refarch-bkp-plan-deletion-rejected-while-selection-exists."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "refarch-bkp-plan-deletion-rejected-while-selection-exists"
GROUP = "server-side"
SERVICES = ["backup", "iam"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Deleting a backup plan that still carries a selection is rejected InvalidRequestException and
    the plan survives intact; deleting the selection first makes the same delete succeed.
    """
    backup = ctx.client("backup")
    vault = _create_vault(ctx)
    role_arn = _create_backup_role(ctx)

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
    deleted = {"done": False}

    def _delete_plan_net() -> None:
        if deleted["done"]:
            return
        try:
            backup.delete_backup_plan(BackupPlanId=plan_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    ctx.on_cleanup(_delete_plan_net)

    selection_id = _create_selection(ctx, plan_id, {
        "SelectionName": "TagSelection",
        "IamRoleArn": role_arn,
        "ListOfTags": [{
            "ConditionType": "STRINGEQUALS",
            "ConditionKey": "daily-backup",
            "ConditionValue": "true",
        }],
    })

    version_before = backup.get_backup_plan(BackupPlanId=plan_id)["VersionId"]
    code, message = _error(lambda: backup.delete_backup_plan(BackupPlanId=plan_id))
    assert code == "InvalidRequestException", (
        f"deleting plan {plan_id!r} while selection {selection_id!r} exists must be rejected "
        f"InvalidRequestException, got {code!r}"
    )
    expected_message = "Related backup plan selections must be deleted prior to backup plan deletion"
    assert message == expected_message, f"expected message {expected_message!r}, got {message!r}"

    # the effect is ABSENT: neither the plan nor its selection was removed or superseded
    still = backup.get_backup_plan(BackupPlanId=plan_id)
    assert still["VersionId"] == version_before, (
        f"the rejected delete must not create a new plan version: {version_before!r} -> "
        f"{still['VersionId']!r}"
    )
    assert "DeletionDate" not in still, (
        f"the rejected delete must not mark the plan deleted; GetBackupPlan returned "
        f"DeletionDate={still.get('DeletionDate')!r}"
    )
    survivors = [s["SelectionId"] for s in _list_all_selections(backup, plan_id)]
    assert survivors == [selection_id], (
        f"the selection must survive the rejected plan delete; the plan's selections are "
        f"{survivors!r}"
    )

    # positive control, same file: remove the one blocking thing and the same call succeeds
    backup.delete_backup_selection(BackupPlanId=plan_id, SelectionId=selection_id)
    assert _list_all_selections(backup, plan_id) == [], (
        "the selection delete must leave the plan with none"
    )
    resp = backup.delete_backup_plan(BackupPlanId=plan_id)
    deleted["done"] = True
    assert resp["BackupPlanId"] == plan_id, (
        f"DeleteBackupPlan echoed plan {resp['BackupPlanId']!r}, expected {plan_id!r}"
    )
    assert resp.get("DeletionDate") is not None, (
        f"a successful plan delete must report a DeletionDate, got {resp!r}"
    )
    gone, gone_message = _error(lambda: backup.get_backup_plan(BackupPlanId=plan_id))
    assert gone == "ResourceNotFoundException", (
        f"after a successful delete, GetBackupPlan must raise ResourceNotFoundException -- the "
        f"DeletionDate in the delete response is NOT also readable back through Get; got {gone!r}"
    )
    # the not-found message for this dead id is NOT one fixed string: a GetBackupPlan right after
    # the delete lands on one of two known backend replicas mid-propagation, and reports either the
    # ARN-qualified or the generic form depending on which; both are exact AWS strings, so either
    # is accepted, but nothing else is.
    plan_arn = f"arn:aws:backup:{ctx.region}:{ctx.account}:backup-plan:{plan_id}"
    expected_not_found_messages = {
        f"Failed reading latest version of backup plan {plan_arn} - backup plan does not exist!",
        "Failed reading Backup plan with provided version",
    }
    assert gone_message in expected_not_found_messages, (
        f"expected one of {expected_not_found_messages!r}, got {gone_message!r}"
    )
    # a mutation on the dead id fails too -- the plan cannot be deleted a second time.
    again, again_message = _error(lambda: backup.delete_backup_plan(BackupPlanId=plan_id))
    assert again == "ResourceNotFoundException", (
        f"a second DeleteBackupPlan on the deleted plan {plan_id!r} must raise "
        f"ResourceNotFoundException, got {again!r}"
    )
    assert again_message in expected_not_found_messages, (
        f"expected one of {expected_not_found_messages!r}, got {again_message!r}"
    )


# ===== helpers =====
def _error(fn) -> tuple[str, str]:
    """The AWS (code, message) fn() raises; raises if the call unexpectedly SUCCEEDS."""
    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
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


def _create_selection(ctx, plan_id: str, selection: dict) -> str:
    """Create the selection, retrying while the fresh role propagates. The cleanup net tolerates the
    selection already being gone -- the happy path deletes it as the positive control."""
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

            def _net(sid=sid) -> None:
                try:
                    backup.delete_backup_selection(BackupPlanId=plan_id, SelectionId=sid)
                except ClientError as exc:
                    if exc.response["Error"]["Code"] not in (
                        "ResourceNotFoundException", "InvalidParameterValueException"
                    ):
                        raise

            ctx.on_cleanup(_net)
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
