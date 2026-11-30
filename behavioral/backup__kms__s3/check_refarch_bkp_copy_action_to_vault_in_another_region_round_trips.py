"""refarch-bkp-copy-action-to-vault-in-another-region-round-trips."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "refarch-bkp-copy-action-to-vault-in-another-region-round-trips"
GROUP = "server-side"
SERVICES = ["backup", "kms"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A rule's CopyActions[] carries a DestinationBackupVaultArn whose region is NOT the plan's
    region, that ARN resolves to a live vault when read from that other region, and the destination
    vault has its own AWS-managed key -- distinct from the source vault's key.
    """
    backup = ctx.client("backup")
    # region literals: the cross-region pair needs a second, distinct region; either of the two
    # always-on commercial regions is valid, so pick whichever is not ctx.region.
    far_region = "us-east-1" if ctx.region != "us-east-1" else "us-west-2"
    assert far_region != ctx.region, f"the destination region must differ from {ctx.region!r}"

    src_vault, src_key = _create_vault(ctx, ctx.region)
    dst_vault, dst_key = _create_vault(ctx, far_region)

    dst_arn = ctx.client("backup", region=far_region).describe_backup_vault(
        BackupVaultName=dst_vault
    )["BackupVaultArn"]
    assert f":{far_region}:" in dst_arn, (
        f"the destination vault ARN must carry its own region; got {dst_arn!r}"
    )

    plan_id = backup.create_backup_plan(
        BackupPlan={
            "BackupPlanName": ctx.unique_name("sim2real-bkp-plan-"),
            "Rules": [{
                "RuleName": "DailyWithCopy",
                "TargetBackupVaultName": src_vault,
                "ScheduleExpression": "cron(0 0 * * ? *)",
                "Lifecycle": {"DeleteAfterDays": 35},
                "CopyActions": [{
                    "DestinationBackupVaultArn": dst_arn,
                    "Lifecycle": {"DeleteAfterDays": 35},
                }],
            }],
        },
        BackupPlanTags={"sim2real": "refarch-bkp"},
    )["BackupPlanId"]
    ctx.on_cleanup(lambda: backup.delete_backup_plan(BackupPlanId=plan_id))

    rule = backup.get_backup_plan(BackupPlanId=plan_id)["BackupPlan"]["Rules"][0]
    copies = rule.get("CopyActions") or []
    assert len(copies) == 1, f"declared 1 CopyAction, the rule reports {len(copies)}: {copies!r}"
    copy = copies[0]
    assert copy["DestinationBackupVaultArn"] == dst_arn, (
        f"the copy destination came back {copy['DestinationBackupVaultArn']!r}, declared {dst_arn!r}"
    )
    assert copy.get("Lifecycle") == {"DeleteAfterDays": 35}, (
        f"the CopyAction's own lifecycle must round-trip independently of the rule's; got "
        f"{copy.get('Lifecycle')!r}"
    )
    # the rule's own vault stays the SOURCE one: a copy action does not retarget the rule
    assert rule["TargetBackupVaultName"] == src_vault, (
        f"adding a CopyAction must not change the rule's target vault; it now reads "
        f"{rule['TargetBackupVaultName']!r}, declared {src_vault!r}"
    )

    # The destination's region is derived from the ARN, not assumed -- and it is the far one.
    parts = copy["DestinationBackupVaultArn"].split(":")
    assert len(parts) >= 6 and parts[3] == far_region, (
        f"the stored destination ARN must still name region {far_region!r}; ARN parses to "
        f"{parts!r}"
    )

    # Each region's vault has its OWN AWS-managed key. Cross-region copy re-encrypts, which is why
    # the source key being the AWS-managed default does not block it.
    assert src_key != dst_key, (
        f"the source and destination vaults must hold different KMS keys (one per region); both "
        f"report {src_key!r}"
    )
    for region, key in ((ctx.region, src_key), (far_region, dst_key)):
        assert f":{region}:" in key, (
            f"the vault in {region!r} must be encrypted by a key in that same region; got {key!r}"
        )
        meta = ctx.client("kms", region=region).describe_key(KeyId=key)["KeyMetadata"]
        assert meta["KeyManager"] == "AWS", (
            f"the {region!r} vault's key must be the AWS-managed Backup key, DescribeKey says "
            f"KeyManager={meta['KeyManager']!r}"
        )


def _create_vault(ctx, region: str) -> tuple[str, str]:
    """A vault in `region`, plus its reported key ARN. Cleanup is one call per region -- both are
    instant deletes with no recovery points, so there is nothing to interleave and wait on."""
    backup = ctx.client("backup", region=region)
    name = ctx.unique_name("sim2real-bkp-vault-")
    backup.create_backup_vault(BackupVaultName=name, BackupVaultTags={"sim2real": "refarch-bkp"})
    ctx.on_cleanup(lambda: backup.delete_backup_vault(BackupVaultName=name))
    return name, backup.describe_backup_vault(BackupVaultName=name)["EncryptionKeyArn"]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
