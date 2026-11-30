"""vault-name-reusable-after-delete."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vault-name-reusable-after-delete"
GROUP = "vault-identity"
SERVICES = ["backup"]

_DUPLICATE = ("AlreadyExistsException", "Backup vault with the same name already exists")
_DELETED_READ = ("AccessDeniedException", "Insufficient privileges to perform this action.")


def expect_error(fn, code: str, message: str) -> None:
    """Assert ``fn()`` raises exactly ``(code, message)``; an unexpected success fails."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        assert err["Code"] == code, f"expected {code!r}, got {err['Code']!r}: {err.get('Message')!r}"
        assert err["Message"] == message, f"expected message {message!r}, got {err.get('Message')!r}"
        return
    raise AssertionError(f"expected the call to be refused with {code!r}, but it succeeded: {result!r}")


def _poll_error(fn, code: str, message: str, *, budget_s: float = 60.0, interval_s: float = 2.0) -> None:
    """Poll ``fn()`` until it raises exactly ``(code, message)``, bounded by ``budget_s``."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            result = fn()
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] == code:
                assert err["Message"] == message, (
                    f"expected message {message!r} for {code}, got {err.get('Message')!r}"
                )
                return
            if time.monotonic() > deadline:
                raise AssertionError(
                    f"expected {code!r}, still getting {err['Code']!r}: {err.get('Message')!r} "
                    f"after {budget_s}s"
                )
            time.sleep(interval_s)
            continue
        if time.monotonic() > deadline:
            raise AssertionError(
                f"expected the call to be refused with {code!r}, but it kept succeeding: {result!r}"
            )
        time.sleep(interval_s)


def _delete_vault_if_present(backup, name: str) -> None:
    """Delete the vault; a refusal is tolerated only when a describe confirms the vault is gone."""
    try:
        backup.delete_backup_vault(BackupVaultName=name)
        return
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("ResourceNotFoundException", "AccessDeniedException"):
            raise
    try:
        backup.describe_backup_vault(BackupVaultName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] in ("ResourceNotFoundException", "AccessDeniedException"):
            return
        raise
    raise AssertionError(f"DeleteBackupVault was refused but vault {name!r} still exists")


@tags("axis:rejection", "cap:c1", "concern:representation", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Deleting a backup vault frees its name: a same-named CreateBackupVault afterward
    succeeds with the same ARN, a later CreationDate, zero recovery points, and the name
    listed exactly once; a duplicate create and a post-delete read are refused.
    """
    backup = ctx.client("backup")
    name = ctx.unique_name("sim2real-behav-vault-")

    first = backup.create_backup_vault(BackupVaultName=name)
    # One cleanup covers both incarnations: they share the name.
    ctx.on_cleanup(lambda: _delete_vault_if_present(backup, name))
    first_arn = first["BackupVaultArn"]
    first_created = first["CreationDate"]

    expect_error(lambda: backup.create_backup_vault(BackupVaultName=name), *_DUPLICATE)

    backup.delete_backup_vault(BackupVaultName=name)

    _poll_error(lambda: backup.describe_backup_vault(BackupVaultName=name), *_DELETED_READ)

    second = backup.create_backup_vault(BackupVaultName=name)
    second_arn = second["BackupVaultArn"]
    second_created = second["CreationDate"]

    assert second_arn == first_arn, (
        f"recreated vault ARN {second_arn!r} differs from the original {first_arn!r}"
    )
    assert second_created > first_created, (
        f"recreated vault CreationDate {second_created!r} is not later than the "
        f"original {first_created!r}"
    )

    described = backup.describe_backup_vault(BackupVaultName=name)
    assert described["NumberOfRecoveryPoints"] == 0, (
        f"recreated vault reports {described['NumberOfRecoveryPoints']!r} recovery points, expected 0"
    )

    points = []
    for page in backup.get_paginator("list_recovery_points_by_backup_vault").paginate(
        BackupVaultName=name
    ):
        points.extend(page["RecoveryPoints"])
    assert points == [], f"recreated vault lists recovery points {points!r}, expected none"

    names = []
    for page in backup.get_paginator("list_backup_vaults").paginate():
        names.extend(v["BackupVaultName"] for v in page["BackupVaultList"])
    matches = [n for n in names if n == name]
    assert len(matches) == 1, f"{name!r} appears {len(matches)} time(s) in ListBackupVaults, expected 1"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
