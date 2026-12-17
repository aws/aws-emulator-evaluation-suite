"""cluster-group-delete-retains-automated-backup-on-request."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cluster-group-delete-retains-automated-backup-on-request"
GROUP = "cluster-groups"
SERVICES = ["rds"]

_RESOURCE_ID = re.compile(r"^clustergroup-[0-9a-f]{32}$")
_GROUP_ARN = re.compile(r"^arn:aws[a-z-]*:rds:[a-z0-9-]+:[0-9]{12}:cluster-group:clustergroup-[0-9a-f]{32}$")
_BACKUP_ARN = re.compile(r"^arn:aws[a-z-]*:rds:[a-z0-9-]+:[0-9]{12}:cluster-group-auto-backup:cgab-[0-9a-f]+$")

_BACKUP_TAGS = [{"Key": "sim2real", "Value": "group-backup"}]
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


@tags("axis:happy-path", "cap:c2", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Deleting a DB cluster group with DeleteAutomatedBackups false leaves a retained automated
    backup under the group's resource id, tagged by the create's TagSpecifications; deleting
    that backup removes it from the list.
    """
    rds = ctx.client("rds")
    name = ctx.unique_name("sim2real-behav-cgab-").lower()

    created = rds.create_db_cluster_group(
        DBClusterGroupIdentifier=name,
        Engine="aurora-mysql",
        BackupRetentionPeriod=3,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
        TagSpecifications=[{"ResourceType": "cluster-group-auto-backup", "Tags": _BACKUP_TAGS}],
    )["DBClusterGroup"]
    ctx.on_cleanup(lambda: _drop_group(ctx, rds, name))
    resource_id = created["DBClusterGroupResourceId"]
    group_arn = created["DBClusterGroupArn"]
    assert _RESOURCE_ID.match(resource_id), f"resource id has shape {resource_id!r}"
    assert _GROUP_ARN.match(group_arn), f"group ARN has shape {group_arn!r}"
    assert group_arn.endswith(f":cluster-group:{resource_id}"), (
        f"group ARN {group_arn!r} does not end in the group's resource id"
    )

    live = _poll(
        ctx,
        lambda: _group_or_none(rds, name),
        lambda g: g is not None and g["Status"] == "available",
        f"group {name} available",
    )
    assert live["BackupRetentionPeriod"] == 3, f"retention read back {live['BackupRetentionPeriod']!r}"
    assert live["TagList"] == [{"Key": "sim2real", "Value": CHECK}], f"group tags {live['TagList']!r}"

    deleted = rds.delete_db_cluster_group(
        DBClusterGroupIdentifier=name, DeleteAutomatedBackups=False
    )["DBClusterGroup"]
    ctx.on_cleanup(lambda: _drop_backup(ctx, rds, name, resource_id))
    assert deleted["DBClusterGroupResourceId"] == resource_id, (
        f"delete answered for resource id {deleted['DBClusterGroupResourceId']!r}"
    )

    _poll(ctx, lambda: _group_or_none(rds, name), lambda g: g is None, f"group {name} gone")

    retained = _poll(
        ctx,
        lambda: _backups(rds, resource_id),
        lambda b: len(b) == 1 and b[0]["Status"] == "retained",
        "one retained automated backup",
    )[0]
    assert retained["DBClusterGroupResourceId"] == resource_id, (
        f"backup names resource id {retained['DBClusterGroupResourceId']!r}"
    )
    assert retained["DBClusterGroupIdentifier"] == name, (
        f"backup names group {retained['DBClusterGroupIdentifier']!r}, expected {name!r}"
    )
    assert retained["DBClusterGroupArn"] == group_arn, "backup names a different group ARN"
    assert retained["Engine"] == "aurora-mysql", f"backup engine {retained['Engine']!r}"
    assert retained["Region"] == ctx.region, f"backup Region {retained['Region']!r}"
    window = retained["RestoreWindow"]
    assert window["EarliestTime"] <= window["LatestTime"], f"restore window is inverted: {window!r}"
    assert retained["TagList"] == _BACKUP_TAGS, (
        f"backup tags {retained['TagList']!r}, expected the create's cluster-group-auto-backup tags"
    )
    backup_arn = retained["DBClusterGroupAutomatedBackupArn"]
    assert _BACKUP_ARN.match(backup_arn), f"backup ARN has shape {backup_arn!r}"

    removed = rds.delete_db_cluster_group_automated_backup(DBClusterGroupResourceId=resource_id)
    gone = removed["DBClusterGroupAutomatedBackup"]
    assert gone["DBClusterGroupAutomatedBackupArn"] == backup_arn, "delete answered another backup"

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
