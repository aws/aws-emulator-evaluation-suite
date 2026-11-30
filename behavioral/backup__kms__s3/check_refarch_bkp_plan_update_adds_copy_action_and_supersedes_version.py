"""refarch-bkp-plan-update-adds-copy-action-and-supersedes-version."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "refarch-bkp-plan-update-adds-copy-action-and-supersedes-version"
GROUP = "server-side"
SERVICES = ["backup"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Adding a CopyAction to an existing plan mints a new VersionId while the BackupPlanId stays
    stable; the superseded version remains readable and carries a DeletionDate, and the current
    rule keeps every field the update did not resend -- including a re-minted RuleId.
    """
    backup = ctx.client("backup")
    vault = _create_vault(ctx)
    # region literals: the cross-region pair needs a second, distinct region; either of the two
    # always-on commercial regions is valid, so pick whichever is not ctx.region.
    far_region = "us-east-1" if ctx.region != "us-east-1" else "us-west-2"
    account = ctx.client("sts").get_caller_identity()["Account"]
    dest_arn = (f"arn:aws:backup:{far_region}:{account}:backup-vault:"
                f"{ctx.unique_name('sim2real-bkp-dest-')}")

    rule_name = ctx.unique_name("sim2real-bkp-rule-")
    created = backup.create_backup_plan(
        BackupPlan={
            "BackupPlanName": ctx.unique_name("sim2real-bkp-plan-"),
            "Rules": [{
                "RuleName": rule_name,
                "TargetBackupVaultName": vault,
                "ScheduleExpression": "cron(0 0 * * ? *)",
                "Lifecycle": {"DeleteAfterDays": 35},
            }],
        },
        BackupPlanTags={"sim2real": "refarch-bkp"},
    )
    plan_id, v0 = created["BackupPlanId"], created["VersionId"]
    ctx.on_cleanup(lambda: backup.delete_backup_plan(BackupPlanId=plan_id))

    before = backup.get_backup_plan(BackupPlanId=plan_id)["BackupPlan"]
    rule_id_before = before["Rules"][0]["RuleId"]

    # read-modify-write, with RuleId stripped because the update API refuses it
    rules = []
    for rule in before["Rules"]:
        rule = {k: v for k, v in rule.items() if k != "RuleId"}
        rule["CopyActions"] = [{"DestinationBackupVaultArn": dest_arn,
                                "Lifecycle": {"DeleteAfterDays": 35}}]
        rules.append(rule)
    updated = backup.update_backup_plan(
        BackupPlanId=plan_id,
        BackupPlan={"BackupPlanName": before["BackupPlanName"], "Rules": rules},
    )

    assert updated["BackupPlanId"] == plan_id, (
        f"an update must not re-mint the plan id: {plan_id!r} -> {updated['BackupPlanId']!r}"
    )
    v1 = updated["VersionId"]
    assert v1 != v0, (
        f"UpdateBackupPlan must mint a new VersionId; it returned the original {v0!r}"
    )

    versions = _list_all_versions(backup, plan_id)
    assert len(versions) == 2, (
        f"the plan must now have exactly 2 versions, ListBackupPlanVersions returned "
        f"{[v.get('VersionId') for v in versions]!r}"
    )
    by_version = {v["VersionId"]: v for v in versions}
    assert set(by_version) == {v0, v1}, (
        f"the two versions must be {sorted((v0, v1))!r}, got {sorted(by_version)!r}"
    )
    assert by_version[v0].get("DeletionDate") is not None, (
        f"the superseded version {v0!r} must carry a DeletionDate, its row is {by_version[v0]!r}"
    )
    assert by_version[v1].get("DeletionDate") is None, (
        f"the current version {v1!r} must NOT carry a DeletionDate, its row is {by_version[v1]!r}"
    )

    # the old version is still readable, and still has no copy action
    old = backup.get_backup_plan(BackupPlanId=plan_id, VersionId=v0)["BackupPlan"]
    assert "CopyActions" not in old["Rules"][0], (
        f"fetching the superseded version must return the pre-update rule; it reads "
        f"{old['Rules'][0]!r}"
    )

    # the current plan has the copy action AND kept what the update never resent
    now = backup.get_backup_plan(BackupPlanId=plan_id)["BackupPlan"]["Rules"][0]
    assert [c["DestinationBackupVaultArn"] for c in now["CopyActions"]] == [dest_arn], (
        f"the current rule's copy destinations are {now.get('CopyActions')!r}, expected the one "
        f"{dest_arn!r}"
    )
    # The RuleId is VERSION-scoped, not plan-scoped: an update re-mints it even for a rule whose
    # RuleName and every other field are unchanged. Measured on real AWS -- which is why the
    # read-modify-write above has to strip the key rather than resend it.
    assert now["RuleId"] != rule_id_before, (
        f"an update must re-mint the rule's RuleId; it is still {rule_id_before!r}"
    )
    assert len(now["RuleId"]) == 36, f"the new RuleId must be a uuid, got {now['RuleId']!r}"
    assert now["RuleName"] == rule_name, (
        f"the rule's NAME is what survives an update, and it came back {now['RuleName']!r}"
    )
    assert old["Rules"][0]["RuleId"] == rule_id_before, (
        f"the superseded version must still report its own RuleId {rule_id_before!r}, got "
        f"{old['Rules'][0]['RuleId']!r}"
    )
    assert now["StartWindowMinutes"] == 480 and now["CompletionWindowMinutes"] == 10080, (
        f"the service-defaulted windows must survive an update that resent them verbatim; got "
        f"start={now['StartWindowMinutes']!r} completion={now['CompletionWindowMinutes']!r}"
    )
    assert now["Lifecycle"] == {"DeleteAfterDays": 35}, (
        f"the rule's own lifecycle must be unchanged by adding a copy action, got "
        f"{now['Lifecycle']!r}"
    )


def _list_all_versions(backup, plan_id: str) -> list[dict]:
    out: list[dict] = []
    if backup.can_paginate("list_backup_plan_versions"):
        for page in backup.get_paginator("list_backup_plan_versions").paginate(
            BackupPlanId=plan_id
        ):
            out.extend(page.get("BackupPlanVersionsList") or [])
        return out
    token = None
    while True:
        kw = {"BackupPlanId": plan_id}
        if token:
            kw["NextToken"] = token
        resp = backup.list_backup_plan_versions(**kw)
        out.extend(resp.get("BackupPlanVersionsList") or [])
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
