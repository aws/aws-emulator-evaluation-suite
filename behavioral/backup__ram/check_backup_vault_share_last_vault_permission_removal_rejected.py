"""backup-vault-share-last-vault-permission-removal-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "backup-vault-share-last-vault-permission-removal-rejected"
GROUP = "cross-service"
SERVICES = ["backup", "ram"]

_MIN_DAYS = 7
_MAX_DAYS = 14


def _refusal(fn) -> tuple:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(read, done, what: str, budget_s: float):
    """Poll ``read()`` until ``done`` holds for its answer; raise naming the last answer."""
    deadline = time.monotonic() + budget_s
    last = None
    while True:
        last = read()
        if done(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last answer {last!r}")
        time.sleep(2.0)


def _vault_names(backup) -> set:
    """Names of the air-gapped vaults this account owns, across pages."""
    names = set()
    for page in backup.get_paginator("list_backup_vaults").paginate(
        ByVaultType="LOGICALLY_AIR_GAPPED_BACKUP_VAULT"
    ):
        names.update(v["BackupVaultName"] for v in page["BackupVaultList"])
    return names


def _drop_vault(backup, name: str, budget_s: float) -> None:
    """Delete the vault once it has left CREATING, then list until it is gone."""
    deadline = time.monotonic() + budget_s
    if name not in _vault_names(backup):
        return
    while backup.describe_backup_vault(BackupVaultName=name).get("VaultState") == "CREATING":
        if time.monotonic() > deadline:
            raise AssertionError(f"vault still CREATING {budget_s:.0f}s into its teardown")
        time.sleep(2.0)
    backup.delete_backup_vault(BackupVaultName=name)
    while name in _vault_names(backup):
        if time.monotonic() > deadline:
            raise AssertionError(f"vault still listed {budget_s:.0f}s after its delete")
        time.sleep(2.0)


def _drop_share(ram, share_arn: str, budget_s: float) -> None:
    """Delete the share once no association is in flight, then wait until it reads DELETED."""
    deadline = time.monotonic() + budget_s
    moving = ("ASSOCIATING", "DISASSOCIATING")
    while any(
        a["status"] in moving
        for a in ram.get_resource_share_associations(
            associationType="RESOURCE", resourceShareArns=[share_arn]
        )["resourceShareAssociations"]
    ):
        if time.monotonic() > deadline:
            raise AssertionError(f"share associations still in flight {budget_s:.0f}s into teardown")
        time.sleep(2.0)
    ram.delete_resource_share(resourceShareArn=share_arn)
    while True:
        shares = ram.get_resource_shares(resourceOwner="SELF", resourceShareArns=[share_arn])[
            "resourceShares"
        ]
        if not shares or shares[0]["status"] == "DELETED":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"resource share still {shares[0]['status']!r} after its delete")
        time.sleep(2.0)


def _air_gapped_vault(ctx, backup, budget_s: float) -> tuple:
    """Create an air-gapped vault, register its delete, and wait until it is AVAILABLE."""
    name = ctx.unique_name("sim2real-xsvc-agv-")
    made = backup.create_logically_air_gapped_backup_vault(
        BackupVaultName=name,
        MinRetentionDays=_MIN_DAYS,
        MaxRetentionDays=_MAX_DAYS,
        BackupVaultTags={"sim2real": CHECK},
    )
    ctx.on_cleanup(
        _teardown(lambda: _drop_vault(backup, name, budget_s=600.0), "ResourceNotFoundException")
    )
    arn = made["BackupVaultArn"]
    assert re.fullmatch(
        rf"arn:[^:]+:backup:{re.escape(ctx.region)}:{ctx.account}:backup-vault:{re.escape(name)}",
        arn,
    ), f"vault ARN has the wrong form: {arn!r}"
    assert made["VaultState"] in ("CREATING", "AVAILABLE"), (
        f"a new air-gapped vault started in {made['VaultState']!r}"
    )
    desc = _wait_for(
        lambda: backup.describe_backup_vault(BackupVaultName=name),
        lambda d: d.get("VaultState") == "AVAILABLE",
        "vault state AVAILABLE",
        budget_s,
    )
    return arn, desc


def _share_of(ctx, ram, vault_arn: str) -> str:
    """Share the vault with no principals, register the share's delete, wait for ASSOCIATED."""
    share_arn = ram.create_resource_share(
        name=ctx.unique_name("sim2real-xsvc-agv-share-"),
        resourceArns=[vault_arn],
        allowExternalPrincipals=False,
        tags=[{"key": "sim2real", "value": CHECK}],
    )["resourceShare"]["resourceShareArn"]
    ctx.on_cleanup(
        _teardown(lambda: _drop_share(ram, share_arn, 180.0), "UnknownResourceException")
    )
    assert re.fullmatch(
        rf"arn:[^:]+:ram:{re.escape(ctx.region)}:{ctx.account}:resource-share/[0-9a-f-]+", share_arn
    ), f"resource share ARN has the wrong form: {share_arn!r}"
    rows = _wait_for(
        lambda: ram.get_resource_share_associations(
            associationType="RESOURCE", resourceShareArns=[share_arn]
        )["resourceShareAssociations"],
        lambda rs: bool(rs) and all(r["status"] != "ASSOCIATING" for r in rs),
        "vault association settled",
        120.0,
    )
    got = [(r["associatedEntity"], r["status"]) for r in rows]
    assert got == [(vault_arn, "ASSOCIATED")], f"share associations are {got!r}"
    return share_arn


def _vault_budget(ctx) -> float:
    """How long the vault may take to become AVAILABLE, leaving room for the rest."""
    left = ctx.time_left()
    left = 900.0 if left is None else left
    return max(60.0, min(600.0, left - 300.0))


def _attached(ram, share_arn: str) -> list:
    """The (permission ARN, resource type) pairs attached to the share, sorted."""
    perms = ram.list_resource_share_permissions(resourceShareArn=share_arn)["permissions"]
    return sorted((p["arn"], p["resourceType"]) for p in perms)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """RAM refuses to detach the read-only permission while an air-gapped vault in the share
    still uses it (InvalidParameterException), while a permission no resource uses detaches.
    """
    backup = ctx.client("backup")
    ram = ctx.client("ram")
    vault_arn, _ = _air_gapped_vault(ctx, backup, budget_s=_vault_budget(ctx))
    share_arn = _share_of(ctx, ram, vault_arn)

    partition = share_arn.split(":")[1]
    vault_perm = f"arn:{partition}:ram::aws:permission/AWSRAMPermissionBackupVaultReadOnly"
    subnet_perm = f"arn:{partition}:ram::aws:permission/AWSRAMDefaultPermissionSubnet"
    added = ram.associate_resource_share_permission(
        resourceShareArn=share_arn, permissionArn=subnet_perm, replace=True
    )
    assert added["returnValue"] is True, f"attaching the subnet permission returned {added!r}"
    before = _wait_for(
        lambda: _attached(ram, share_arn), lambda ps: len(ps) == 2, "two permissions attached", 60.0
    )

    got = _refusal(
        lambda: ram.disassociate_resource_share_permission(
            resourceShareArn=share_arn, permissionArn=vault_perm
        )
    )
    assert got == (
        "InvalidParameterException",
        f"The default permission {vault_perm} cannot be disassociated because it is the last "
        "permission being used by resources of type backup:BackupVault in the share.",
    ), f"detaching the vault's permission was answered {got!r}"
    assert _attached(ram, share_arn) == before, "a refused detach changed the share's permissions"

    dropped = ram.disassociate_resource_share_permission(
        resourceShareArn=share_arn, permissionArn=subnet_perm
    )
    assert dropped["returnValue"] is True, f"detaching the unused permission returned {dropped!r}"
    end = _wait_for(
        lambda: _attached(ram, share_arn), lambda ps: len(ps) == 1, "one permission attached", 60.0
    )
    assert end == [(vault_perm, "backup:BackupVault")], f"share ends with permissions {end!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
