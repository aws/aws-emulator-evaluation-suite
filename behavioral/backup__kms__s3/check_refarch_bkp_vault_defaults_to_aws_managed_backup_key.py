"""refarch-bkp-vault-defaults-to-aws-managed-backup-key."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "refarch-bkp-vault-defaults-to-aws-managed-backup-key"
GROUP = "server-side"
SERVICES = ["backup", "kms"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A vault created with no CMK reports a KMS key ARN that resolves, in KMS, to the AWS-managed
    `alias/aws/backup` key of this account and region, and reports itself unlocked with no
    recovery points.
    """
    backup = ctx.client("backup")
    kms = ctx.client("kms")

    name = ctx.unique_name("sim2real-bkp-vault-")
    created = backup.create_backup_vault(
        BackupVaultName=name, BackupVaultTags={"sim2real": "refarch-bkp"}
    )
    ctx.on_cleanup(lambda: backup.delete_backup_vault(BackupVaultName=name))

    account = ctx.client("sts").get_caller_identity()["Account"]
    expected_arn = f"arn:aws:backup:{ctx.region}:{account}:backup-vault:{name}"
    assert created["BackupVaultArn"] == expected_arn, (
        f"CreateBackupVault returned {created['BackupVaultArn']!r}, expected {expected_arn!r} -- "
        f"the ARN is derived from the region and account, not minted freely"
    )

    vault = backup.describe_backup_vault(BackupVaultName=name)
    assert vault["BackupVaultArn"] == created["BackupVaultArn"], (
        f"DescribeBackupVault reports {vault['BackupVaultArn']!r} but CreateBackupVault returned "
        f"{created['BackupVaultArn']!r}"
    )
    assert vault.get("Locked") is False, (
        f"a vault created with no lock configuration must report Locked=False (present, not "
        f"absent -- a caller has to be able to tell 'unlocked' from 'unknown'); got "
        f"{vault.get('Locked')!r}"
    )
    assert vault.get("NumberOfRecoveryPoints") == 0, (
        f"a fresh vault holds 0 recovery points, DescribeBackupVault says "
        f"{vault.get('NumberOfRecoveryPoints')!r}"
    )
    assert vault.get("VaultType") == "BACKUP_VAULT", (
        f"VaultType came back {vault.get('VaultType')!r}, expected 'BACKUP_VAULT'"
    )

    key_arn = vault.get("EncryptionKeyArn")
    assert isinstance(key_arn, str) and key_arn.startswith(f"arn:aws:kms:{ctx.region}:{account}:key/"), (
        f"a vault with no declared CMK must still report a KMS key ARN in its own region and "
        f"account; got {key_arn!r}"
    )

    # The cross-service half: the ARN must name a key KMS actually has, and it must be the
    # AWS-managed Backup key rather than a customer-managed one.
    meta = kms.describe_key(KeyId=key_arn)["KeyMetadata"]
    assert meta["Arn"] == key_arn, (
        f"kms:DescribeKey resolved {key_arn!r} to a different ARN {meta['Arn']!r}"
    )
    assert meta["KeyManager"] == "AWS", (
        f"the default vault key must be AWS-managed; DescribeKey reports KeyManager="
        f"{meta['KeyManager']!r}"
    )
    assert meta["KeyState"] == "Enabled", f"the default vault key is {meta['KeyState']!r}"

    aliases = sorted(a["AliasName"] for a in kms.list_aliases(KeyId=key_arn)["Aliases"])
    assert "alias/aws/backup" in aliases, (
        f"the key the vault reports must carry the alias 'alias/aws/backup'; ListAliases for that "
        f"key returned {aliases!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
