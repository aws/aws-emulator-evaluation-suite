"""air-gapped-vault-shares-through-ram-with-its-compliance-lock."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "air-gapped-vault-shares-through-ram-with-its-compliance-lock"
GROUP = "cross-service"
SERVICES = ["backup", "ram"]

_MIN_DAYS = 7
_MAX_DAYS = 21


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


def _resources_listed(ram, **filters) -> list:
    """Every RAM resource row this account owns that matches ``filters``, across pages."""
    rows = []
    kwargs = {"resourceOwner": "SELF", **filters}
    while True:
        page = ram.list_resources(**kwargs)
        rows.extend(page["resources"])
        token = page.get("nextToken")
        if not token:
            return rows
        kwargs["nextToken"] = token


def _attached(ram, share_arn: str) -> list:
    """The (permission ARN, resource type) pairs attached to the share, sorted."""
    perms = ram.list_resource_share_permissions(resourceShareArn=share_arn)["permissions"]
    return sorted((p["arn"], p["resourceType"]) for p in perms)


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An air-gapped vault comes up locked from creation with the window it was given, and RAM
    takes it into a share as a backup:BackupVault under the vault's read-only permission.

    Reference: https://docs.aws.amazon.com/aws-backup/latest/devguide/logicallyairgappedvault.html
    """
    backup = ctx.client("backup")
    ram = ctx.client("ram")
    vault_arn, desc = _air_gapped_vault(ctx, backup, budget_s=_vault_budget(ctx))
    assert desc["VaultType"] == "LOGICALLY_AIR_GAPPED_BACKUP_VAULT", (
        f"VaultType is {desc.get('VaultType')!r}, expected LOGICALLY_AIR_GAPPED_BACKUP_VAULT"
    )
    assert desc["Locked"] is True, (
        f"an air-gapped vault comes with its vault lock applied; Locked={desc.get('Locked')!r}"
    )
    assert desc.get("LockDate") == desc["CreationDate"], (
        "a compliance-mode lock with no grace time is immutable from creation; LockDate is "
        f"{desc.get('LockDate')!r}, CreationDate {desc['CreationDate']!r}"
    )
    window = (desc.get("MinRetentionDays"), desc.get("MaxRetentionDays"))
    assert window == (_MIN_DAYS, _MAX_DAYS), (
        f"lock retention window is {window!r}, expected {(_MIN_DAYS, _MAX_DAYS)!r}"
    )

    share_arn = _share_of(ctx, ram, vault_arn)

    rows = _wait_for(
        lambda: _resources_listed(ram, resourceArns=[vault_arn]),
        lambda rs: any(r["resourceShareArn"] == share_arn for r in rs),
        "vault listed under the share",
        60.0,
    )
    mine = [(r["arn"], r["type"]) for r in rows if r["resourceShareArn"] == share_arn]
    assert mine == [(vault_arn, "backup:BackupVault")], f"ListResources rows for the vault: {mine!r}"

    partition = share_arn.split(":")[1]
    vault_perm = f"arn:{partition}:ram::aws:permission/AWSRAMPermissionBackupVaultReadOnly"
    attached = _attached(ram, share_arn)
    assert attached == [(vault_perm, "backup:BackupVault")], f"share permissions are {attached!r}"

    # Resource types are case-insensitive; the user guide filters with backup:backup-vault.
    for rtype in ("backup:BackupVault", "backup:backup-vault"):
        typed = _resources_listed(ram, resourceType=rtype, resourceShareArns=[share_arn])
        assert [r["arn"] for r in typed] == [vault_arn], (
            f"a {rtype} filter on the share listed {[r['arn'] for r in typed]!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
