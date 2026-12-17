"""vault-with-asymmetric-key-rejected."""

from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vault-with-asymmetric-key-rejected"
GROUP = "server-side"
SERVICES = ["backup", "kms"]

_TAG = {"sim2real": "xsvc-backup-kms-asym"}


def _refused(call):
    """(code, message) of a refused call; a call that succeeds raises with its answer."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, got a success: {answer!r}")


def _schedule(kms, key_id):
    """Schedule the key's deletion; one already pending is accepted only when read as pending."""
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return
        if exc.response["Error"]["Code"] != "KMSInvalidStateException":
            raise
        if kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"] != "PendingDeletion":
            raise


def _assert_key_arn(ctx, meta):
    """A new single-Region key has a UUID KeyId and an ARN in this Region and account ending in
    that KeyId."""
    uuid = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
    assert re.fullmatch(uuid, meta["KeyId"]), "CreateKey must answer a UUID KeyId"
    assert re.fullmatch(
        rf"arn:[^:]+:kms:{re.escape(ctx.region)}:{ctx.account}:key/{re.escape(meta['KeyId'])}",
        meta["Arn"],
    ), "CreateKey must answer a key ARN in this Region and account that ends in its KeyId"


def _vault_names(backup):
    """Every vault name ListBackupVaults reports, across all pages."""
    return {
        v["BackupVaultName"]
        for page in backup.get_paginator("list_backup_vaults").paginate()
        for v in page["BackupVaultList"]
    }


def _remove_vault(backup, name, made):
    """Delete the vault when it was made or is listed, then wait until the listing drops it."""
    if name not in made and name not in _vault_names(backup):
        return
    backup.delete_backup_vault(BackupVaultName=name)
    deadline = time.monotonic() + 60
    while name in _vault_names(backup):
        if time.monotonic() > deadline:
            raise RuntimeError("vault still listed 60 s after DeleteBackupVault")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateBackupVault refuses an asymmetric RSA KMS key and creates no vault, while the same
    request naming a symmetric customer key creates a vault that reports it.
    """
    backup = ctx.client("backup")
    kms = ctx.client("kms")
    kms_tags = [{"TagKey": k, "TagValue": v} for k, v in _TAG.items()]

    rsa = kms.create_key(Description="sim2real rsa key", KeySpec="RSA_2048",
                         KeyUsage="ENCRYPT_DECRYPT", Tags=kms_tags)["KeyMetadata"]
    ctx.on_cleanup(lambda kid=rsa["KeyId"]: _schedule(kms, kid))
    _assert_key_arn(ctx, rsa)
    sym = kms.create_key(Description="sim2real symmetric key", Tags=kms_tags)["KeyMetadata"]
    ctx.on_cleanup(lambda kid=sym["KeyId"]: _schedule(kms, kid))
    _assert_key_arn(ctx, sym)
    assert rsa["Arn"] != sym["Arn"], "two CreateKey calls must answer two distinct key ARNs"
    assert (rsa["KeySpec"], sym["KeySpec"]) == ("RSA_2048", "SYMMETRIC_DEFAULT"), (
        f"KMS made keys of spec {(rsa['KeySpec'], sym['KeySpec'])!r}"
    )

    bad = ctx.unique_name("sim2real-xsvc-vault-")
    made = set()
    ctx.on_cleanup(lambda: _remove_vault(backup, bad, made))
    got = _refused(lambda: backup.create_backup_vault(
        BackupVaultName=bad, EncryptionKeyArn=rsa["Arn"], BackupVaultTags=_TAG))
    # The message names the KMS API member that carries the key spec.
    spec_member = "CustomerMasterKeySpec"
    want = (
        "InvalidParameterValueException",
        f"Invalid Key provided by the user. {spec_member} of type RSA_2048 is not "
        "supported. Please use type of SYMMETRIC_DEFAULT.",
    )
    assert got == want, f"CreateBackupVault with an RSA key: expected {want!r}, got {got!r}"
    assert bad not in _vault_names(backup), (
        "no vault may be listed under the refused name after the refusal"
    )

    good = ctx.unique_name("sim2real-xsvc-vault-")
    ctx.on_cleanup(lambda: _remove_vault(backup, good, made))
    backup.create_backup_vault(BackupVaultName=good, EncryptionKeyArn=sym["Arn"],
                               BackupVaultTags=_TAG)
    made.add(good)
    reported = backup.describe_backup_vault(BackupVaultName=good)["EncryptionKeyArn"]
    assert reported == sym["Arn"], (
        f"the control vault must report its symmetric key; got {reported!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
