"""vault-with-disabled-customer-key-rejected."""

from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vault-with-disabled-customer-key-rejected"
GROUP = "server-side"
SERVICES = ["backup", "kms"]

_TAG = {"sim2real": "xsvc-backup-kms-disabled"}
# A single-Region KMS key id is a lowercase UUID.
_KEY_ID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _refusal(call):
    """(code, message) of the refused call; a success raises, naming what came back."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _retire_key(kms, key_id):
    """Schedule the key for deletion; an already-scheduled key is accepted only once read so."""
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return
        if exc.response["Error"]["Code"] != "KMSInvalidStateException":
            raise
        if kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"] != "PendingDeletion":
            raise


def _vault_names(backup):
    """Every vault name ListBackupVaults reports, across all pages."""
    return {
        v["BackupVaultName"]
        for page in backup.get_paginator("list_backup_vaults").paginate()
        for v in page["BackupVaultList"]
    }


def _drop_vault(backup, name, made):
    """Delete the vault when it was made or is listed, then wait until the listing drops it."""
    if name not in made and name not in _vault_names(backup):
        return
    backup.delete_backup_vault(BackupVaultName=name)
    deadline = time.monotonic() + 60
    while name in _vault_names(backup):
        if time.monotonic() > deadline:
            raise RuntimeError("vault still listed 60 s after DeleteBackupVault")
        time.sleep(2)


def _key_state(kms, key_id, want, budget_s=60):
    deadline = time.monotonic() + budget_s
    state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
    while state != want:
        if time.monotonic() > deadline:
            raise AssertionError(f"key never reached {want!r}; last state {state!r}")
        time.sleep(2)
        state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateBackupVault refuses a customer KMS key that is disabled, creates no vault, and the
    identical request succeeds once the key is enabled again, reporting that key.
    """
    backup = ctx.client("backup")
    kms = ctx.client("kms")

    key = kms.create_key(
        Description="sim2real vault key toggled off",
        Tags=[{"TagKey": k, "TagValue": v} for k, v in _TAG.items()],
    )["KeyMetadata"]
    ctx.on_cleanup(lambda kid=key["KeyId"]: _retire_key(kms, kid))
    key_arn = key["Arn"]
    assert re.fullmatch(_KEY_ID, key["KeyId"]), "CreateKey must answer a UUID KeyId"
    assert re.fullmatch(
        rf"arn:[^:]+:kms:{re.escape(ctx.region)}:{ctx.account}:key/{re.escape(key['KeyId'])}",
        key_arn,
    ), "CreateKey must answer a key ARN in this Region and account that ends in its KeyId"

    kms.disable_key(KeyId=key["KeyId"])
    _key_state(kms, key["KeyId"], "Disabled")

    name = ctx.unique_name("sim2real-xsvc-vault-")
    made = set()
    ctx.on_cleanup(lambda: _drop_vault(backup, name, made))
    got = _refusal(lambda: backup.create_backup_vault(
        BackupVaultName=name, EncryptionKeyArn=key_arn, BackupVaultTags=_TAG))
    want = (
        "InvalidParameterValueException",
        f"Invalid Key provided by the user. {key_arn} is disabled.",
    )
    assert got == want, (
        f"CreateBackupVault with a disabled key: expected {want!r}, got {got!r}"
    )

    listed = _vault_names(backup)
    assert name not in listed, "a refused CreateBackupVault must leave no vault in ListBackupVaults"

    kms.enable_key(KeyId=key["KeyId"])
    _key_state(kms, key["KeyId"], "Enabled")
    answer = backup.create_backup_vault(
        BackupVaultName=name, EncryptionKeyArn=key_arn, BackupVaultTags=_TAG)
    made.add(name)
    assert answer["BackupVaultName"] == name, f"CreateBackupVault answered {answer!r}"
    vault = backup.describe_backup_vault(BackupVaultName=name)
    assert vault["EncryptionKeyArn"] == key_arn, (
        f"the vault must report the re-enabled customer key; got {vault['EncryptionKeyArn']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
