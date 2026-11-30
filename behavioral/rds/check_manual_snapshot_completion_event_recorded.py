"""manual-snapshot-completion-event-recorded."""
from __future__ import annotations

import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "manual-snapshot-completion-event-recorded"
GROUP = "events"
SERVICES = ['rds']


# ===== helpers (self-contained) =====
_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-behav"},
]
_USER = "sim2real"
_PASS = "S2r" + secrets.token_urlsafe(18)


def _budget_s(ctx, cap_s: float) -> float:
    """cap_s, bounded by the runner's remaining time less 5 s so a wait fails with its own message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _poll(fn, pred, *, timeout_s, interval_s=5):
    """Poll fn() until pred(value) or the deadline; returns the last value seen."""
    deadline = time.monotonic() + timeout_s
    val = fn()
    while not pred(val):
        if time.monotonic() >= deadline:
            return val
        time.sleep(min(interval_s, max(0.0, deadline - time.monotonic())))
        val = fn()
    return val


def _instance(rds, inst_id):
    """DescribeDBInstances for one id, or None when it no longer exists."""
    try:
        return rds.describe_db_instances(DBInstanceIdentifier=inst_id)["DBInstances"][0]
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "DBInstanceNotFound":
            return None
        raise


def _wait_instance_available(rds, inst_id, *, timeout_s=1500.0):
    """Poll a DB instance to 'available' and return its describe payload."""
    inst = _poll(lambda: _instance(rds, inst_id),
                 lambda i: i is not None and i.get("DBInstanceStatus") == "available",
                 timeout_s=timeout_s, interval_s=2)
    assert inst is not None, f"DB instance {inst_id} vanished while waiting for 'available'"
    assert inst["DBInstanceStatus"] == "available", (
        f"DB instance {inst_id} did not reach 'available' within {timeout_s}s; "
        f"last status {inst['DBInstanceStatus']!r}")
    return inst


def _delete_instance(rds, inst_id):
    """Best-effort teardown: delete an instance with no final snapshot, retrying busy states."""
    deadline = time.monotonic() + 1500.0
    while True:
        try:
            rds.delete_db_instance(DBInstanceIdentifier=inst_id, SkipFinalSnapshot=True,
                                   DeleteAutomatedBackups=True)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "DBInstanceNotFound":
                return
            if code != "InvalidDBInstanceState" or time.monotonic() >= deadline:
                raise
            if (_instance(rds, inst_id) or {}).get("DBInstanceStatus") in (None, "deleting"):
                break
            time.sleep(2)
    _poll(lambda: _instance(rds, inst_id), lambda i: i is None, timeout_s=1500.0, interval_s=2)


def _delete_when_released(delete, busy_codes, gone_codes, timeout_s=1500.0, interval_s=2):
    """Delete a group, retrying while a resource that is being deleted still uses it."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            delete()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code in gone_codes:
                return
            if code not in busy_codes or time.monotonic() >= deadline:
                raise
            time.sleep(interval_s)


def _snapshot_gone(rds, snap_id):
    """True once DescribeDBSnapshots no longer finds the manual snapshot."""
    try:
        rds.describe_db_snapshots(DBSnapshotIdentifier=snap_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBSnapshotNotFound":
            return True
        raise
    return False


def _delete_snapshot(rds, snap_id):
    """Teardown: delete a manual snapshot once it leaves 'creating', then wait until it is gone."""
    _delete_when_released(lambda: rds.delete_db_snapshot(DBSnapshotIdentifier=snap_id),
                          ("InvalidDBSnapshotState",), ("DBSnapshotNotFound",))
    _poll(lambda: _snapshot_gone(rds, snap_id), bool, timeout_s=1500.0, interval_s=2)


def _network_db_subnet_group(ctx, client) -> str:
    """A DB subnet group over the run's shared network, deleted once nothing uses it."""
    name = ctx.unique_name("sim2real-net-dbsg-")
    client.create_db_subnet_group(
        DBSubnetGroupName=name,
        DBSubnetGroupDescription="sim2real shared network",
        SubnetIds=ctx.network().subnet_ids,
        Tags=[{"Key": "sim2real:managed", "Value": "true"}],
    )
    ctx.on_cleanup(
        lambda: _delete_when_released(
            lambda: client.delete_db_subnet_group(DBSubnetGroupName=name),
            ("InvalidDBSubnetGroupStateFault", "InvalidDBSubnetGroupState"),
            ("DBSubnetGroupNotFoundFault",),
        )
    )
    return name
# ===== end helpers =====


@tags("axis:happy-path", "cap:c2", "plane:control")
def run(ctx) -> None:
    """A manual DB snapshot that reaches 'available' records both RDS-EVENT-0040 'Creating manual
    snapshot' and RDS-EVENT-0042 'Manual snapshot created' for the snapshot.
    """
    rds = ctx.client("rds")
    inst_id = ctx.unique_name("sim2real-behav-inst-")
    rds.create_db_instance(
        DBInstanceIdentifier=inst_id, Engine="postgres", DBInstanceClass="db.t3.micro",
        AllocatedStorage=20, MasterUsername=_USER, MasterUserPassword=_PASS,
        BackupRetentionPeriod=0, DeletionProtection=False, Tags=_TAGS,
        DBSubnetGroupName=_network_db_subnet_group(ctx, rds),
        PubliclyAccessible=False,
    )
    ctx.on_cleanup(lambda: _delete_instance(rds, inst_id))
    _wait_instance_available(rds, inst_id, timeout_s=_budget_s(ctx, 1500.0))
    snap_id = ctx.unique_name("sim2real-behav-snap-")
    rds.create_db_snapshot(DBInstanceIdentifier=inst_id, DBSnapshotIdentifier=snap_id, Tags=_TAGS)
    ctx.on_cleanup(lambda: _delete_snapshot(rds, snap_id))
    snap = _poll(lambda: rds.describe_db_snapshots(DBSnapshotIdentifier=snap_id)["DBSnapshots"][0],
                 lambda s: s["Status"] == "available", timeout_s=_budget_s(ctx, 1500), interval_s=2)
    assert snap["Status"] == "available", f"snapshot status {snap['Status']!r}"

    def messages():
        return [e["Message"].rstrip(".") for page in rds.get_paginator("describe_events").paginate(
            SourceType="db-snapshot", SourceIdentifier=snap_id, Duration=120) for e in page["Events"]]

    seen = _poll(messages, lambda m: "Manual snapshot created" in m, timeout_s=_budget_s(ctx, 300), interval_s=2)
    assert "Creating manual snapshot" in seen, f"snapshot events {seen!r}"
    assert "Manual snapshot created" in seen, (
        f"snapshot {snap_id} is available but its events are {seen!r}: no 'Manual snapshot created'")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
