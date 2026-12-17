"""refarch-bkp-vault-with-a-customer-key-reports-and-resolves-that-key."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "refarch-bkp-vault-with-a-customer-key-reports-and-resolves-that-key"
GROUP = "server-side"
SERVICES = ["backup", "kms"]

_TAGS = {"sim2real": "refarch-bkp"}


def _schedule_key_deletion_checked(kms, **kwargs) -> None:
    """ScheduleKeyDeletion; its invalid-state refusal counts as done only for a key DescribeKey
    reads as pending deletion, and any other state, or a failed read, raises the refusal."""
    try:
        kms.schedule_key_deletion(**kwargs)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "KMSInvalidStateException":
            raise
        try:
            state = kms.describe_key(KeyId=kwargs["KeyId"])["KeyMetadata"]["KeyState"]
        except Exception:
            raise exc
        if state not in ("PendingDeletion", "PendingReplicaDeletion"):
            raise


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A backup vault created with a customer-managed KMS key reports exactly that key ARN in
    DescribeBackupVault and ListBackupVaults, and KMS resolves it as a CUSTOMER key, unlike a twin
    vault created without one, so an encryption review reads the key the operator chose.
    """
    backup = ctx.client("backup")
    kms = ctx.client("kms")

    key = kms.create_key(Description="sim2real backup vault key", KeyUsage="ENCRYPT_DECRYPT",
                         Tags=[{"TagKey": "sim2real", "TagValue": "refarch-bkp"}])["KeyMetadata"]
    ctx.on_cleanup(_teardown(lambda: _schedule_key_deletion_checked(kms, KeyId=key["KeyId"],
                                                               PendingWindowInDays=7),
                             "NotFoundException"))
    key_arn = key["Arn"]

    name = ctx.unique_name("sim2real-bkp-vault-")
    backup.create_backup_vault(BackupVaultName=name, EncryptionKeyArn=key_arn,
                               BackupVaultTags=_TAGS)
    ctx.on_cleanup(_teardown(lambda: backup.delete_backup_vault(BackupVaultName=name),
                             "ResourceNotFoundException"))
    twin = ctx.unique_name("sim2real-bkp-vault-")
    backup.create_backup_vault(BackupVaultName=twin, BackupVaultTags=_TAGS)
    ctx.on_cleanup(_teardown(lambda: backup.delete_backup_vault(BackupVaultName=twin),
                             "ResourceNotFoundException"))

    vault = backup.describe_backup_vault(BackupVaultName=name)
    assert vault["EncryptionKeyArn"] == key_arn, (
        f"DescribeBackupVault must report the customer key the vault was created with; got "
        f"{vault['EncryptionKeyArn']!r}, sent {key_arn!r}"
    )
    assert vault["Locked"] is False, f"a vault with no lock reports Locked {vault['Locked']!r}"
    assert vault["NumberOfRecoveryPoints"] == 0, (
        f"a fresh vault holds 0 recovery points, got {vault['NumberOfRecoveryPoints']!r}"
    )

    listed = {v["BackupVaultName"]: v for page in backup.get_paginator("list_backup_vaults")
              .paginate() for v in page["BackupVaultList"] if v["BackupVaultName"] in (name, twin)}
    assert sorted(listed) == sorted([name, twin]), (
        f"ListBackupVaults must list both vaults, found {sorted(listed)!r}"
    )
    assert listed[name]["EncryptionKeyArn"] == key_arn, (
        f"ListBackupVaults must report the same customer key, got "
        f"{listed[name]['EncryptionKeyArn']!r}"
    )

    meta = kms.describe_key(KeyId=vault["EncryptionKeyArn"])["KeyMetadata"]
    assert (meta["KeyId"], meta["KeyManager"], meta["KeyState"]) == (
        key["KeyId"], "CUSTOMER", "Enabled"), (
        f"the vault's key must resolve in KMS to the enabled customer key; got "
        f"{(meta['KeyId'], meta['KeyManager'], meta['KeyState'])!r}"
    )

    # Differential: a vault declaring no key gets a different, AWS-managed one.
    twin_key = backup.describe_backup_vault(BackupVaultName=twin)["EncryptionKeyArn"]
    assert twin_key != key_arn, "a vault created without a key must not report the customer key"
    twin_meta = kms.describe_key(KeyId=twin_key)["KeyMetadata"]
    assert twin_meta["KeyManager"] == "AWS", (
        f"the twin vault's key must be AWS-managed, KMS says {twin_meta['KeyManager']!r}"
    )


def _teardown(undo, *not_found: str):
    """A cleanup running undo() where a failed delete raises; only not_found codes mean gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
