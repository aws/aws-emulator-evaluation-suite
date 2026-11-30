"""refarch-bkp-plan-rule-defaults-windows-and-omits-cold-storage."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "refarch-bkp-plan-rule-defaults-windows-and-omits-cold-storage"
GROUP = "server-side"
SERVICES = ["backup"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A rule with no windows, timezone or cold-storage key gets 480/10080-minute windows,
    Etc/UTC and no MoveToColdStorageAfterDays, while a sibling rule in the same plan keeps its
    own declared values; a read pinned to the plan's VersionId returns the identical defaults.
    """
    backup = ctx.client("backup")
    vault = _create_vault(ctx)

    partial_name = ctx.unique_name("sim2real-bkp-rule-")
    full_name = ctx.unique_name("sim2real-bkp-rule-full-")
    declared_partial = {
        "RuleName": partial_name,
        "TargetBackupVaultName": vault,
        "ScheduleExpression": "cron(0 0 * * ? *)",
        "Lifecycle": {"DeleteAfterDays": 35},
    }
    declared_full = {
        "RuleName": full_name,
        "TargetBackupVaultName": vault,
        "ScheduleExpression": "cron(0 12 * * ? *)",
        "StartWindowMinutes": 120,
        "CompletionWindowMinutes": 1440,
        "ScheduleExpressionTimezone": "America/New_York",
        "Lifecycle": {"MoveToColdStorageAfterDays": 30, "DeleteAfterDays": 120},
    }
    plan_id = _create_plan(
        ctx, ctx.unique_name("sim2real-bkp-plan-"), [declared_partial, declared_full]
    )

    got = backup.get_backup_plan(BackupPlanId=plan_id)
    plan = got["BackupPlan"]
    rules = plan["Rules"]
    assert len(rules) == 2, f"declared 2 rules, GetBackupPlan returned {len(rules)}: {rules!r}"
    by_name = {r["RuleName"]: r for r in rules}
    assert set(by_name) == {partial_name, full_name}, (
        f"declared rule names {{partial_name, full_name}}, GetBackupPlan returned {set(by_name)!r}"
    )
    partial, full = by_name[partial_name], by_name[full_name]

    # 1. every declared value on the partial rule survives
    assert partial["TargetBackupVaultName"] == vault, (
        f"rule targets {partial['TargetBackupVaultName']!r}, declared {vault!r}"
    )
    assert partial["ScheduleExpression"] == "cron(0 0 * * ? *)", (
        f"ScheduleExpression came back {partial['ScheduleExpression']!r}"
    )

    # 2. the two windows and the timezone the caller never sent are DEFAULTED, not absent
    assert partial.get("StartWindowMinutes") == 480, (
        f"a rule with no StartWindowMinutes must default to 480 (8h); got "
        f"{partial.get('StartWindowMinutes')!r}"
    )
    assert partial.get("CompletionWindowMinutes") == 10080, (
        f"a rule with no CompletionWindowMinutes must default to 10080 (7d); got "
        f"{partial.get('CompletionWindowMinutes')!r}"
    )
    assert partial.get("ScheduleExpressionTimezone") == "Etc/UTC", (
        f"a rule with no ScheduleExpressionTimezone must default to 'Etc/UTC'; got "
        f"{partial.get('ScheduleExpressionTimezone')!r}"
    )

    # 3. the nested lifecycle stays a map holding exactly the one declared key
    assert partial["Lifecycle"] == {"DeleteAfterDays": 35}, (
        f"Lifecycle must hold exactly the declared DeleteAfterDays; got {partial['Lifecycle']!r}"
    )

    # 4. the omission stays an omission -- this is the strongest of the four
    assert "MoveToColdStorageAfterDays" not in partial["Lifecycle"], (
        f"MoveToColdStorageAfterDays was never declared and must be ABSENT, not defaulted; "
        f"Lifecycle is {partial['Lifecycle']!r}"
    )
    for never_sent in ("RecoveryPointTags", "CopyActions", "EnableContinuousBackup"):
        assert never_sent not in partial, (
            f"{never_sent} was never declared and must be absent from the rule; "
            f"rule is {partial!r}"
        )

    # 5. the RuleId is minted by the service, not echoed
    partial_rule_id = partial.get("RuleId")
    assert isinstance(partial_rule_id, str) and len(partial_rule_id) == 36, (
        f"the service must mint a uuid RuleId for a rule the caller gave none; got "
        f"{partial_rule_id!r}"
    )
    assert plan["BackupPlanName"].startswith("sim2real-bkp-plan-"), (
        f"BackupPlanName came back {plan['BackupPlanName']!r}"
    )

    # 6. the sibling rule's own explicit windows, timezone and lifecycle are untouched by the
    # OTHER rule's defaulting -- defaulting is per-rule, not plan-wide
    assert full.get("StartWindowMinutes") == 120, (
        f"the full rule declared StartWindowMinutes=120; got {full.get('StartWindowMinutes')!r}"
    )
    assert full.get("CompletionWindowMinutes") == 1440, (
        f"the full rule declared CompletionWindowMinutes=1440; got "
        f"{full.get('CompletionWindowMinutes')!r}"
    )
    assert full.get("ScheduleExpressionTimezone") == "America/New_York", (
        f"the full rule declared ScheduleExpressionTimezone='America/New_York'; got "
        f"{full.get('ScheduleExpressionTimezone')!r}"
    )
    assert full["Lifecycle"] == {"MoveToColdStorageAfterDays": 30, "DeleteAfterDays": 120}, (
        f"the full rule's declared lifecycle must round-trip unchanged; got {full['Lifecycle']!r}"
    )

    # 7. the defaults are the stored version's fact, not recomputed on every anonymous read: a
    # read pinned to this plan's own VersionId returns the identical defaulted partial rule
    pinned = backup.get_backup_plan(BackupPlanId=plan_id, VersionId=got["VersionId"])[
        "BackupPlan"
    ]
    pinned_partial = {r["RuleName"]: r for r in pinned["Rules"]}[partial_name]
    assert pinned_partial.get("StartWindowMinutes") == 480, (
        f"a VersionId-pinned read must carry the same defaulted StartWindowMinutes; got "
        f"{pinned_partial.get('StartWindowMinutes')!r}"
    )
    assert pinned_partial.get("CompletionWindowMinutes") == 10080, (
        f"a VersionId-pinned read must carry the same defaulted CompletionWindowMinutes; got "
        f"{pinned_partial.get('CompletionWindowMinutes')!r}"
    )
    assert "MoveToColdStorageAfterDays" not in pinned_partial["Lifecycle"], (
        f"a VersionId-pinned read must keep MoveToColdStorageAfterDays absent too; Lifecycle is "
        f"{pinned_partial['Lifecycle']!r}"
    )


def _create_vault(ctx) -> str:
    backup = ctx.client("backup")
    name = ctx.unique_name("sim2real-bkp-vault-")
    backup.create_backup_vault(BackupVaultName=name, BackupVaultTags={"sim2real": "refarch-bkp"})
    ctx.on_cleanup(lambda: backup.delete_backup_vault(BackupVaultName=name))
    return name


def _create_plan(ctx, name: str, rules: list[dict]) -> str:
    backup = ctx.client("backup")
    plan_id = backup.create_backup_plan(
        BackupPlan={"BackupPlanName": name, "Rules": rules},
        BackupPlanTags={"sim2real": "refarch-bkp"},
    )["BackupPlanId"]
    ctx.on_cleanup(lambda: backup.delete_backup_plan(BackupPlanId=plan_id))
    return plan_id


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
