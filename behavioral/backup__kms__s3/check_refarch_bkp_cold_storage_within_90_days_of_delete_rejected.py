"""refarch-bkp-cold-storage-within-90-days-of-delete-rejected."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "refarch-bkp-cold-storage-within-90-days-of-delete-rejected"
GROUP = "server-side"
SERVICES = ["backup"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A rule whose DeleteAfterDays is less than 90 days after its MoveToColdStorageAfterDays is
    rejected InvalidParameterValueException with no plan created; the same rule with the interval at
    exactly 90 days is accepted and round-trips both numbers.
    """
    backup = ctx.client("backup")
    vault = _create_vault(ctx)

    def _plan(name_suffix: str, lifecycle: dict) -> dict:
        return {
            "BackupPlanName": ctx.unique_name(f"sim2real-bkp-{name_suffix}-"),
            "Rules": [{
                "RuleName": ctx.unique_name("sim2real-bkp-rule-"),
                "TargetBackupVaultName": vault,
                "ScheduleExpression": "cron(0 0 * * ? *)",
                "Lifecycle": lifecycle,
            }],
        }

    # break exactly one thing: the interval, 60 - 30 = 30 days, under the service's 90-day minimum
    bad = _plan("bad", {"MoveToColdStorageAfterDays": 30, "DeleteAfterDays": 60})
    code, message = _error_code_and_message(lambda: backup.create_backup_plan(BackupPlan=bad))
    assert code == "InvalidParameterValueException", (
        f"a lifecycle with cold storage at 30d and delete at 60d must be rejected "
        f"InvalidParameterValueException, got {code!r}"
    )
    assert message == (
        "Error in some rules due to : Invalid lifecycle. DeleteAfterDays cannot be less than 90 "
        "days apart from MoveToColdStorageAfterDays"
    ), f"unexpected rejection message for the 30d/60d lifecycle: {message!r}"

    # the effect is ABSENT: no plan by the rejected name was created. Filtered to this check's own
    # name, not an account-wide count, so a concurrent run's plan cannot move it.
    named = [p["BackupPlanId"] for p in _list_all_plans(backup)
             if p["BackupPlanName"] == bad["BackupPlanName"]]
    assert named == [], (
        f"the rejected CreateBackupPlan must create nothing; ListBackupPlans lists "
        f"{bad['BackupPlanName']!r} as {named!r}"
    )

    # positive control, same file: exactly 90 days apart is accepted
    ok = backup.create_backup_plan(
        BackupPlan=_plan("ok", {"MoveToColdStorageAfterDays": 30, "DeleteAfterDays": 120}),
        BackupPlanTags={"sim2real": "refarch-bkp"},
    )
    plan_id = ok["BackupPlanId"]
    ctx.on_cleanup(lambda: backup.delete_backup_plan(BackupPlanId=plan_id))
    # the same listing that showed the rejected name absent DOES show the accepted plan
    listed = [p["BackupPlanId"] for p in _list_all_plans(backup) if p["BackupPlanId"] == plan_id]
    assert listed == [plan_id], f"the accepted plan {plan_id} is not in ListBackupPlans: {listed!r}"

    rule = backup.get_backup_plan(BackupPlanId=plan_id)["BackupPlan"]["Rules"][0]
    assert rule["Lifecycle"] == {"MoveToColdStorageAfterDays": 30, "DeleteAfterDays": 120}, (
        f"the accepted lifecycle must round-trip both numbers unchanged, got {rule['Lifecycle']!r}"
    )


def _error_code_and_message(fn) -> tuple[str, str]:
    """The (code, message) fn() raises; raises if the call unexpectedly SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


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


def _create_vault(ctx) -> str:
    backup = ctx.client("backup")
    name = ctx.unique_name("sim2real-bkp-vault-")
    backup.create_backup_vault(BackupVaultName=name, BackupVaultTags={"sim2real": "refarch-bkp"})
    ctx.on_cleanup(lambda: backup.delete_backup_vault(BackupVaultName=name))
    return name


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
