"""refarch-bkp-duplicate-vault-name-rejected-in-region-only."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "refarch-bkp-duplicate-vault-name-rejected-in-region-only"
GROUP = "server-side"
SERVICES = ["backup"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Re-creating a backup vault's name in the SAME region is rejected AlreadyExistsException and
    leaves the original untouched, while the identical name in ANOTHER region creates a distinct,
    independent vault -- backup vault name uniqueness is scoped to account+region, not account alone.
    """
    backup = ctx.client("backup")
    # region literals: the cross-region pair needs a second, distinct region; either of the two
    # always-on commercial regions is valid, so pick whichever is not ctx.region.
    far_region = "us-east-1" if ctx.region != "us-east-1" else "us-west-2"
    account = ctx.client("sts").get_caller_identity()["Account"]

    name = ctx.unique_name("sim2real-bkp-vault-")
    backup.create_backup_vault(BackupVaultName=name, BackupVaultTags={"sim2real": "refarch-bkp"})
    ctx.on_cleanup(lambda: backup.delete_backup_vault(BackupVaultName=name))
    before = backup.describe_backup_vault(BackupVaultName=name)

    # break exactly one thing: reuse the name in the region that already has it
    got = _error(lambda: backup.create_backup_vault(
        BackupVaultName=name, BackupVaultTags={"sim2real": "refarch-bkp-dup"}
    ))
    assert got == ("AlreadyExistsException", "Backup vault with the same name already exists"), (
        f"re-creating vault {name!r} in {ctx.region!r} must be rejected AlreadyExistsException with "
        f"the fixed duplicate-name message, got {got!r}"
    )

    # the effect is ABSENT: the original vault is not replaced, re-created or re-tagged
    after = backup.describe_backup_vault(BackupVaultName=name)
    assert after["CreationDate"] == before["CreationDate"], (
        f"the rejected create must not touch the existing vault: CreationDate moved from "
        f"{before['CreationDate']!r} to {after['CreationDate']!r}"
    )
    assert after["BackupVaultArn"] == before["BackupVaultArn"], (
        f"the vault ARN changed from {before['BackupVaultArn']!r} to {after['BackupVaultArn']!r}"
    )
    tags_now = backup.list_tags(ResourceArn=after["BackupVaultArn"])["Tags"]
    assert tags_now.get("sim2real") == "refarch-bkp", (
        f"the rejected create must not have applied its own tags; the vault's tags are {tags_now!r}"
    )

    # positive control, same file: the same name in another region is a different vault
    far = ctx.client("backup", region=far_region)
    far_created = far.create_backup_vault(
        BackupVaultName=name, BackupVaultTags={"sim2real": "refarch-bkp"}
    )
    ctx.on_cleanup(lambda: far.delete_backup_vault(BackupVaultName=name))
    assert far_created["BackupVaultArn"] == (
        f"arn:aws:backup:{far_region}:{account}:backup-vault:{name}"
    ), (
        f"the {far_region!r} vault must carry its own region in its ARN, got "
        f"{far_created['BackupVaultArn']!r}"
    )
    assert far_created["BackupVaultArn"] != before["BackupVaultArn"], (
        f"the two same-named vaults must be distinct resources; both report "
        f"{before['BackupVaultArn']!r}"
    )
    assert far.describe_backup_vault(BackupVaultName=name)["NumberOfRecoveryPoints"] == 0, (
        "the second-region vault must be a fresh, independent vault"
    )


def _error(fn) -> tuple[str, str]:
    """The AWS (code, message) fn() raises; raises if the call unexpectedly SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
