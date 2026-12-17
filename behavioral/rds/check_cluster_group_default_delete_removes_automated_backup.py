"""cluster-group-default-delete-removes-automated-backup."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cluster-group-default-delete-removes-automated-backup"
GROUP = "cluster-groups"
SERVICES = ["rds"]

_RESOURCE_ID = re.compile(r"^clustergroup-[0-9a-f]{32}$")
_GROUP_ARN = re.compile(r"^arn:aws[a-z-]*:rds:[a-z0-9-]+:[0-9]{12}:cluster-group:clustergroup-[0-9a-f]{32}$")
_BACKUP_ARN = re.compile(r"^arn:aws[a-z-]*:rds:[a-z0-9-]+:[0-9]{12}:cluster-group-auto-backup:cgab-[0-9a-f]+$")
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


def _listed(rds, name) -> bool:
    """Whether the unfiltered DescribeDBClusterGroups listing names ``name``."""
    marker = None
    while True:
        kwargs = {"MaxRecords": 20} if marker is None else {"MaxRecords": 20, "Marker": marker}
        page = rds.describe_db_cluster_groups(**kwargs)
        if any(g["DBClusterGroupIdentifier"] == name for g in page["DBClusterGroups"]):
            return True
        marker = page.get("Marker")
        if not marker:
            return False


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


@tags("axis:happy-path", "cap:c2", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A DB cluster group lists with an active automated backup; a delete without
    DeleteAutomatedBackups removes the group from the listing and its backup with it.
    """
    rds = ctx.client("rds")
    name = ctx.unique_name("sim2real-behav-cgdef-").lower()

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
    assert _poll(ctx, lambda: _listed(rds, name), bool, f"group {name} listed"), "never listed"
    active = _poll(
        ctx,
        lambda: _backups(rds, resource_id),
        lambda b: len(b) == 1 and b[0]["Status"] == "active",
        "the group's automated backup active",
    )[0]
    assert _BACKUP_ARN.match(active["DBClusterGroupAutomatedBackupArn"]), "backup ARN shape"

    deleted = rds.delete_db_cluster_group(DBClusterGroupIdentifier=name)["DBClusterGroup"]
    assert deleted["DBClusterGroupResourceId"] == resource_id, "delete answered another group"
    _poll(ctx, lambda: _group_or_none(rds, name), lambda g: g is None, f"group {name} gone")
    _poll(ctx, lambda: _listed(rds, name), lambda seen: not seen, f"group {name} unlisted")
    _poll(ctx, lambda: _backups(rds, resource_id), lambda b: not b, "automated backup removed")

    code, message = _refusal(
        lambda: rds.describe_db_cluster_group_automated_backups(DBClusterGroupResourceId=resource_id)
    )
    assert (code, message) == ("DBClusterGroupAutomatedBackupNotFound", _NO_BACKUP_MESSAGE), (
        f"reading the removed backup answered {code!r}: {message!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
