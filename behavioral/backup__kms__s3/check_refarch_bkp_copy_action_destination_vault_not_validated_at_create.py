"""refarch-bkp-copy-action-destination-vault-not-validated-at-create."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "refarch-bkp-copy-action-destination-vault-not-validated-at-create"
GROUP = "server-side"
SERVICES = ["backup"]


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A CopyAction naming a destination vault that does NOT exist in the destination region is
    ACCEPTED by CreateBackupPlan and round-trips verbatim -- while DescribeBackupVault for that same
    name in that same region refuses with AccessDeniedException, not ResourceNotFoundException.
    """
    from botocore.exceptions import ClientError

    backup = ctx.client("backup")
    # region literals: the cross-region pair needs a second, distinct region; either of the two
    # always-on commercial regions is valid, so pick whichever is not ctx.region.
    far_region = "us-east-1" if ctx.region != "us-east-1" else "us-west-2"
    account = ctx.client("sts").get_caller_identity()["Account"]

    src_vault = _create_vault(ctx, ctx.region)
    absent_name = ctx.unique_name("sim2real-bkp-absent-")
    absent_arn = f"arn:aws:backup:{far_region}:{account}:backup-vault:{absent_name}"

    # (a) the destination really is absent, and the code AWS answers with is the surprising one
    far_backup = ctx.client("backup", region=far_region)
    got = _error(lambda: far_backup.describe_backup_vault(BackupVaultName=absent_name))
    assert got == ("AccessDeniedException", "Insufficient privileges to perform this action."), (
        f"DescribeBackupVault on a vault that does not exist must answer AccessDeniedException "
        f"'Insufficient privileges to perform this action.' (measured on real AWS), got {got!r}"
    )
    listed = [v["BackupVaultName"] for v in _list_all_vaults(far_backup)]
    assert absent_name not in listed, (
        f"{absent_name!r} must not exist in {far_region!r}; ListBackupVaults returned {listed!r}"
    )

    # (b) the plan referencing it is nevertheless accepted, and stores the ARN verbatim
    plan_id = backup.create_backup_plan(
        BackupPlan={
            "BackupPlanName": ctx.unique_name("sim2real-bkp-plan-"),
            "Rules": [{
                "RuleName": "DailyWithDanglingCopy",
                "TargetBackupVaultName": src_vault,
                "ScheduleExpression": "cron(0 0 * * ? *)",
                "Lifecycle": {"DeleteAfterDays": 35},
                "CopyActions": [{"DestinationBackupVaultArn": absent_arn}],
            }],
        },
        BackupPlanTags={"sim2real": "refarch-bkp"},
    )["BackupPlanId"]
    ctx.on_cleanup(lambda: backup.delete_backup_plan(BackupPlanId=plan_id))

    rule = backup.get_backup_plan(BackupPlanId=plan_id)["BackupPlan"]["Rules"][0]
    copies = rule.get("CopyActions") or []
    assert len(copies) == 1, (
        f"the accepted plan must hold exactly the one dangling CopyAction, got {copies!r}"
    )
    assert copies[0]["DestinationBackupVaultArn"] == absent_arn, (
        f"the dangling destination must be stored verbatim, got "
        f"{copies[0]['DestinationBackupVaultArn']!r}, sent {absent_arn!r}"
    )

    # (c) the CopyAction's own omission stays omitted -- no lifecycle was declared for it
    assert "Lifecycle" not in copies[0], (
        f"no CopyAction lifecycle was declared, so none may be invented; got {copies[0]!r}"
    )

    # (d) acceptance is not blanket permissiveness: the SAME call with a malformed destination is
    # refused, so (b) is a measured boundary rather than an emulator that validates nothing.
    bad_name = ctx.unique_name("sim2real-bkp-plan-")
    bad = _error(lambda: backup.create_backup_plan(BackupPlan={
        "BackupPlanName": bad_name,
        "Rules": [{
            "RuleName": "DailyWithMalformedCopy",
            "TargetBackupVaultName": src_vault,
            "ScheduleExpression": "cron(0 0 * * ? *)",
            "Lifecycle": {"DeleteAfterDays": 35},
            "CopyActions": [{"DestinationBackupVaultArn": "not-an-arn"}],
        }],
    }))
    assert bad == ("InvalidParameterValueException", "Invalid backup vault ARN"), (
        f"a malformed DestinationBackupVaultArn must still be rejected with "
        f"InvalidParameterValueException 'Invalid backup vault ARN', got {bad!r}"
    )
    try:
        remaining = [p["BackupPlanName"] for p in _list_all_plans(backup)]
    except ClientError as exc:  # pragma: no cover - listing is not the subject
        raise AssertionError(f"ListBackupPlans failed: {exc}") from exc
    # Filtered by the rejected plan's own NAME (the rule name never appears in the listing), and
    # the accepted plan from (b) is the control that this listing shows what exists.
    assert bad_name not in remaining, (
        f"the rejected plan {bad_name!r} must not exist; ListBackupPlans returned {remaining!r}"
    )
    assert plan_id in [p["BackupPlanId"] for p in _list_all_plans(backup)], (
        f"the accepted plan {plan_id} is missing from ListBackupPlans"
    )


def _error(fn) -> tuple[str, str]:
    """The AWS (code, message) fn() raises; raises if the call unexpectedly SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _list_all_vaults(backup) -> list[dict]:
    out: list[dict] = []
    if backup.can_paginate("list_backup_vaults"):
        for page in backup.get_paginator("list_backup_vaults").paginate():
            out.extend(page.get("BackupVaultList") or [])
        return out
    token = None
    while True:
        resp = backup.list_backup_vaults(**({"NextToken": token} if token else {}))
        out.extend(resp.get("BackupVaultList") or [])
        token = resp.get("NextToken")
        if not token:
            return out


def _list_all_plans(backup) -> list[dict]:
    out: list[dict] = []
    if backup.can_paginate("list_backup_plans"):
        for page in backup.get_paginator("list_backup_plans").paginate():
            out.extend(page.get("BackupPlansList") or [])
        return out
    token = None
    while True:
        resp = backup.list_backup_plans(**({"NextToken": token} if token else {}))
        out.extend(resp.get("BackupPlansList") or [])
        token = resp.get("NextToken")
        if not token:
            return out


def _create_vault(ctx, region: str) -> str:
    backup = ctx.client("backup", region=region)
    name = ctx.unique_name("sim2real-bkp-vault-")
    backup.create_backup_vault(BackupVaultName=name, BackupVaultTags={"sim2real": "refarch-bkp"})
    ctx.on_cleanup(lambda: backup.delete_backup_vault(BackupVaultName=name))
    return name


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
