"""refarch-bkp-conditions-selection-round-trips-alongside-resources."""

from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "refarch-bkp-conditions-selection-round-trips-alongside-resources"
GROUP = "server-side"
SERVICES = ["backup", "iam"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A selection declared with an ARN in `Resources` plus a condition in the newer `Conditions`
    grammar round-trips both independently, and leaves `ListOfTags` -- the older tag grammar the
    caller did not use -- as an empty container rather than populated or absent.
    """
    backup = ctx.client("backup")
    vault = _create_vault(ctx)
    role_arn = _create_backup_role(ctx)
    plan_id = _create_plan(ctx, vault)

    resource_arn = f"arn:aws:dynamodb:{ctx.region}:{ctx.account}:table/sim2real-bkp-tbl"
    condition = {"ConditionKey": "aws:ResourceTag/daily-backup", "ConditionValue": "true"}
    declared = {
        "SelectionName": "ConditionsSelection",
        "IamRoleArn": role_arn,
        "Resources": [resource_arn],
        "Conditions": {"StringEquals": [condition]},
    }
    selection_id = _create_selection(ctx, plan_id, declared)
    assert isinstance(selection_id, str) and len(selection_id) == 36, (
        f"the service must mint a uuid SelectionId; got {selection_id!r}"
    )

    listed = _list_all_selections(backup, plan_id)
    assert [s["SelectionId"] for s in listed] == [selection_id], (
        f"ListBackupSelections must report exactly the one selection {selection_id!r}, got "
        f"{[s.get('SelectionId') for s in listed]!r}"
    )

    got = backup.get_backup_selection(BackupPlanId=plan_id, SelectionId=selection_id)
    sel = got["BackupSelection"]

    assert sel["SelectionName"] == "ConditionsSelection", (
        f"SelectionName came back {sel['SelectionName']!r}"
    )
    assert sel["IamRoleArn"] == role_arn, (
        f"the selection's role came back {sel['IamRoleArn']!r}, declared {role_arn!r}"
    )
    assert sel.get("Resources") == [resource_arn], (
        f"the declared Resources ARN {resource_arn!r} must round-trip; got {sel.get('Resources')!r}"
    )
    assert sel.get("Conditions") == {
        "StringEquals": [condition], "StringNotEquals": [], "StringLike": [], "StringNotLike": [],
    }, (
        f"the declared StringEquals condition {condition!r} must round-trip value-for-value under "
        f"the other three operators as empty lists; got {sel.get('Conditions')!r}"
    )

    # The LEGACY tag grammar the caller never sent comes back as an EMPTY CONTAINER, not absent and
    # not populated from the Conditions grammar.
    assert sel.get("ListOfTags") == [], (
        f"a Resources+Conditions selection must report ListOfTags as an empty list, not the "
        f"condition folded into the legacy grammar; got {sel.get('ListOfTags')!r}"
    )
    assert sel.get("NotResources") == [], (
        f"a selection with no excluded resources must report NotResources as an empty list, got "
        f"{sel.get('NotResources')!r}"
    )

    assert got["BackupPlanId"] == plan_id, f"selection reports plan {got['BackupPlanId']!r}"


def _list_all_selections(backup, plan_id: str) -> list[dict]:
    """Every selection, paginated -- the account is shared and a plan can carry several."""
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
    """Create the selection, retrying AccessDenied while the fresh role propagates.

    IAM exposes no condition reporting that a role has become assumable by another service, so the
    bounded retry at FIRST USE is the barrier.
    """
    from botocore.exceptions import ClientError

    backup = ctx.client("backup")
    deadline = time.monotonic() + 60
    last = None
    while True:
        try:
            resp = backup.create_backup_selection(BackupPlanId=plan_id, BackupSelection=selection)
            sid = resp["SelectionId"]
            ctx.on_cleanup(
                lambda: backup.delete_backup_selection(BackupPlanId=plan_id, SelectionId=sid)
            )
            return sid
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            last = f"{code}: {exc.response['Error'].get('Message')}"
            if code not in ("AccessDeniedException", "InvalidParameterValueException"):
                raise
            if time.monotonic() >= deadline:
                raise AssertionError(
                    f"CreateBackupSelection never succeeded for a valid role: {last}"
                )
            time.sleep(5)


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
