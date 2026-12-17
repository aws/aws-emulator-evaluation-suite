"""cluster-group-live-automated-backup-delete-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cluster-group-live-automated-backup-delete-rejected"
GROUP = "cluster-groups"
SERVICES = ["rds"]

_RESOURCE_ID = re.compile(r"^clustergroup-[0-9a-f]{32}$")
_GROUP_ARN = re.compile(r"^arn:aws[a-z-]*:rds:[a-z0-9-]+:[0-9]{12}:cluster-group:clustergroup-[0-9a-f]{32}$")
_BACKUP_ARN = re.compile(r"^arn:aws[a-z-]*:rds:[a-z0-9-]+:[0-9]{12}:cluster-group-auto-backup:cgab-[0-9a-f]+$")
_LIVE_GROUP_MESSAGE = (
    "Aurora can't delete the cluster group automated backup because the cluster group still"
    " exists. You can only delete automated backups of deleted cluster groups."
)
_NO_BACKUP_MESSAGE = (
    "Aurora can't find the specified auto backup for cluster group. Verify that the resource"
    " exists and is available in your account."
)


def _cap(ctx, want: float) -> float:
    left = ctx.time_left()
    return want if left is None else max(5.0, min(want, left - 120.0))


def _code(exc: ClientError) -> str:
    return exc.response["Error"]["Code"]


def _refusal(fn):
    """(Error.Code, Error.Message) of the ClientError fn() raises; an unexpected success fails."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _poll(ctx, read, done, what: str, want_s: float = 600.0):
    """Re-read until ``done(value)``; read first, at most 2 s between reads."""
    deadline = time.monotonic() + _cap(ctx, want_s)
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {what}; last read {value!r}")
        time.sleep(2)


def _group_or_none(rds, name):
    try:
        return rds.describe_db_cluster_groups(DBClusterGroupIdentifier=name)["DBClusterGroups"][0]
    except ClientError as exc:
        if _code(exc) == "DBClusterGroupNotFound":
            return None
        raise


def _backups(rds, resource_id):
    try:
        return rds.describe_db_cluster_group_automated_backups(
            DBClusterGroupResourceId=resource_id
        )["DBClusterGroupAutomatedBackups"]
    except ClientError as exc:
        if _code(exc) == "DBClusterGroupAutomatedBackupNotFound":
            return []
        raise


def _drop_group(ctx, rds, name):
    try:
        rds.delete_db_cluster_group(DBClusterGroupIdentifier=name, DeleteAutomatedBackups=True)
    except ClientError as exc:
        if _code(exc) != "DBClusterGroupNotFound":
            raise
    _poll(ctx, lambda: _group_or_none(rds, name), lambda g: g is None, f"group {name} gone", 300.0)


def _drop_backup(ctx, rds, name, resource_id):
    # The retained backup is removable once its group has finished deleting.
    _poll(ctx, lambda: _group_or_none(rds, name), lambda g: g is None, f"group {name} gone", 300.0)
    try:
        rds.delete_db_cluster_group_automated_backup(DBClusterGroupResourceId=resource_id)
    except ClientError as exc:
        if _code(exc) != "DBClusterGroupAutomatedBackupNotFound":
            raise
    _poll(ctx, lambda: _backups(rds, resource_id), lambda b: not b, "retained backup gone", 300.0)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """The automated backup of a DB cluster group that still exists cannot be deleted on its own;
    it stays listed, and the same delete succeeds once the group is deleted with it retained.
    """
    rds = ctx.client("rds")
    name = ctx.unique_name("sim2real-behav-cglive-").lower()

    created = rds.create_db_cluster_group(
        DBClusterGroupIdentifier=name,
        Engine="aurora-mysql",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["DBClusterGroup"]
    ctx.on_cleanup(lambda: _drop_group(ctx, rds, name))
    resource_id = created["DBClusterGroupResourceId"]
    assert _RESOURCE_ID.match(resource_id), f"resource id has shape {resource_id!r}"
    assert _GROUP_ARN.match(created["DBClusterGroupArn"]), "group ARN has an unexpected shape"

    _poll(
        ctx,
        lambda: _group_or_none(rds, name),
        lambda g: g is not None and g["Status"] == "available",
        f"group {name} available",
    )
    active = _poll(
        ctx,
        lambda: _backups(rds, resource_id),
        lambda b: len(b) == 1 and b[0]["Status"] == "active",
        "the live group's automated backup active",
    )[0]
    backup_arn = active["DBClusterGroupAutomatedBackupArn"]
    assert _BACKUP_ARN.match(backup_arn), f"backup ARN has shape {backup_arn!r}"
    assert active["DBClusterGroupIdentifier"] == name, (
        f"backup names group {active['DBClusterGroupIdentifier']!r}, expected {name!r}"
    )

    code, message = _refusal(
        lambda: rds.delete_db_cluster_group_automated_backup(DBClusterGroupResourceId=resource_id)
    )
    assert (code, message) == ("InvalidDBClusterGroupAutomatedBackupState", _LIVE_GROUP_MESSAGE), (
        f"deleting a live group's backup answered {code!r}: {message!r}"
    )

    still = _backups(rds, resource_id)
    assert [b["DBClusterGroupAutomatedBackupArn"] for b in still] == [backup_arn], (
        f"after the refused delete the backups read {still!r}"
    )
    assert still[0]["Status"] == "active", f"refused delete moved the backup to {still[0]['Status']!r}"
    group = _group_or_none(rds, name)
    assert group is not None and group["Status"] == "available", f"group read {group!r}"

    rds.delete_db_cluster_group(DBClusterGroupIdentifier=name, DeleteAutomatedBackups=False)
    ctx.on_cleanup(lambda: _drop_backup(ctx, rds, name, resource_id))
    _poll(ctx, lambda: _group_or_none(rds, name), lambda g: g is None, f"group {name} gone")
    _poll(
        ctx,
        lambda: _backups(rds, resource_id),
        lambda b: len(b) == 1 and b[0]["Status"] == "retained",
        "the backup retained",
    )

    removed = rds.delete_db_cluster_group_automated_backup(DBClusterGroupResourceId=resource_id)
    assert removed["DBClusterGroupAutomatedBackup"]["DBClusterGroupAutomatedBackupArn"] == backup_arn, (
        "the delete of the retained backup answered another backup"
    )
    _poll(ctx, lambda: _backups(rds, resource_id), lambda b: not b, "retained backup gone")

    code, message = _refusal(
        lambda: rds.describe_db_cluster_group_automated_backups(DBClusterGroupResourceId=resource_id)
    )
    assert (code, message) == ("DBClusterGroupAutomatedBackupNotFound", _NO_BACKUP_MESSAGE), (
        f"reading the deleted backup answered {code!r}: {message!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
