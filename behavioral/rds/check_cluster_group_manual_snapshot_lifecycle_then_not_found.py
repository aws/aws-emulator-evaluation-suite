"""cluster-group-manual-snapshot-lifecycle-then-not-found."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cluster-group-manual-snapshot-lifecycle-then-not-found"
GROUP = "cluster-groups"
SERVICES = ["rds"]

_ENGINE = "aurora-mysql"
_LABEL = [{"Key": "sim2real", "Value": CHECK}]
_SNAP_MISSING = "DBClusterGroupSnapshotNotFound"
_SNAP_MISSING_MESSAGE = (
    "Aurora can't find a DB cluster group snapshot with the specified identifier. "
    "Verify that the identifier is correct and try again."
)


def _until(read, ok, *, budget_s):
    """read() until ok(value), backing off from 2 s to 15 s; raises quoting the last value."""
    stop = time.monotonic() + budget_s
    nap = 2.0
    value = read()
    while not ok(value):
        if time.monotonic() >= stop:
            raise AssertionError(f"condition unmet after {budget_s}s; last value {value!r}")
        time.sleep(nap)
        nap = min(nap * 1.5, 15.0)
        value = read()
    return value


def _budget(ctx, want_s, keep_s=300.0):
    left = ctx.time_left()
    return want_s if left is None else max(5.0, min(want_s, left - keep_s))


def _group(rds, name):
    try:
        return rds.describe_db_cluster_groups(DBClusterGroupIdentifier=name)["DBClusterGroups"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBClusterGroupNotFound":
            return None
        raise


def _snapshot(rds, snap):
    try:
        found = rds.describe_db_cluster_group_snapshots(
            DBClusterGroupSnapshotIdentifier=snap)["DBClusterGroupSnapshots"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == _SNAP_MISSING:
            return None
        raise
    return found[0] if found else None


def _refusal(fn):
    """(code, message) of the refusal ``fn`` raises; an unexpected success raises."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, got a success: {answer!r}")


def _drop_group(rds, name):
    """Delete the group, waiting out a create still in progress; any other refusal raises."""
    nap = 2.0
    for attempt in range(10):
        try:
            rds.delete_db_cluster_group(DBClusterGroupIdentifier=name)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "DBClusterGroupNotFound":
                return
            if code != "InvalidDBClusterGroupState" or attempt == 9:
                raise
        time.sleep(nap)
        nap = min(nap * 2, 60.0)
    _until(lambda: _group(rds, name), lambda g: g is None, budget_s=600)


def _drop_snapshot(rds, snap):
    try:
        rds.delete_db_cluster_group_snapshot(DBClusterGroupSnapshotIdentifier=snap)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != _SNAP_MISSING:
            raise
    _until(lambda: _snapshot(rds, snap), lambda s: s is None, budget_s=600)


@tags("axis:happy-path", "cap:c4", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A manual snapshot of an available Aurora DB cluster group reaches available naming its
    group, lists under that group, and once deleted is gone: describe and delete answer not found.
    """
    rds = ctx.client("rds")
    group = ctx.unique_name("sim2real-cgsnap-group-").lower()
    created = rds.create_db_cluster_group(
        DBClusterGroupIdentifier=group, Engine=_ENGINE, DeletionProtection=False, Tags=_LABEL,
    )["DBClusterGroup"]
    ctx.on_cleanup(lambda: _drop_group(rds, group))
    assert created["DBClusterGroupIdentifier"] == group, f"create answered {created!r}"
    resource_id = created["DBClusterGroupResourceId"]

    _until(lambda: _group(rds, group),
           lambda g: g is not None and g.get("Status") == "available", budget_s=_budget(ctx, 900))

    snap = ctx.unique_name("sim2real-cgsnap-").lower()
    made = rds.create_db_cluster_group_snapshot(
        DBClusterGroupIdentifier=group, DBClusterGroupSnapshotIdentifier=snap, Tags=_LABEL,
    )["DBClusterGroupSnapshot"]
    ctx.on_cleanup(lambda: _drop_snapshot(rds, snap))
    assert made["DBClusterGroupSnapshotIdentifier"] == snap, f"snapshot create answered {made!r}"

    ready = _until(lambda: _snapshot(rds, snap),
                   lambda s: s is not None and s.get("Status") == "available",
                   budget_s=_budget(ctx, 1200))
    assert ready.get("DBClusterGroupIdentifier") == group, (
        f"the snapshot must name the group it was taken from ({group!r}); got {ready!r}"
    )
    assert ready.get("DBClusterGroupResourceId") == resource_id, (
        f"the snapshot must carry its group's resource id; got {ready.get('DBClusterGroupResourceId')!r}"
    )
    assert ready.get("SnapshotType") == "manual", f"a requested snapshot is manual; got {ready!r}"
    assert ready.get("Engine") == _ENGINE, f"the snapshot keeps the group's engine; got {ready!r}"

    listed = []
    for page in rds.get_paginator("describe_db_cluster_group_snapshots").paginate(
            DBClusterGroupIdentifier=group):
        listed.extend(s["DBClusterGroupSnapshotIdentifier"] for s in page["DBClusterGroupSnapshots"])
    assert snap in listed, f"the group's snapshot listing must hold {snap!r}; got {listed!r}"

    rds.delete_db_cluster_group_snapshot(DBClusterGroupSnapshotIdentifier=snap)
    _until(lambda: _snapshot(rds, snap), lambda s: s is None, budget_s=_budget(ctx, 600))

    code, message = _refusal(lambda: rds.describe_db_cluster_group_snapshots(
        DBClusterGroupSnapshotIdentifier=snap))
    assert (code, message) == (_SNAP_MISSING, _SNAP_MISSING_MESSAGE), (
        f"a deleted snapshot must describe as not found; got {code!r}: {message!r}"
    )
    code, message = _refusal(lambda: rds.delete_db_cluster_group_snapshot(
        DBClusterGroupSnapshotIdentifier=snap))
    assert (code, message) == (_SNAP_MISSING, _SNAP_MISSING_MESSAGE), (
        f"a second delete must be refused as not found; got {code!r}: {message!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
