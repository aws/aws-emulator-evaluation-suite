"""copy-tags-to-snapshot-copies-instance-tags-to-a-manual-snapshot."""
from __future__ import annotations

import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "copy-tags-to-snapshot-copies-instance-tags-to-a-manual-snapshot"
GROUP = "snapshots"
SERVICES = ['rds']


# ===== helpers (self-contained) =====
_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-behav"},
]
_USER = "sim2real"
_PASS = "S2r" + secrets.token_urlsafe(18)


def _poll(fn, pred, *, timeout_s, interval_s=5):
    """Call fn() on a timer until pred() accepts its value or the deadline passes, whichever first."""
    deadline = time.monotonic() + timeout_s
    val = fn()
    while not pred(val):
        if time.monotonic() >= deadline:
            return val
        time.sleep(interval_s)
        val = fn()
    return val


def _instance(rds, inst_id):
    """The matching DescribeDBInstances record, or None once RDS stops listing this id."""
    try:
        return rds.describe_db_instances(DBInstanceIdentifier=inst_id)["DBInstances"][0]
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "DBInstanceNotFound":
            return None
        raise


def _wait_instance_available(rds, inst_id, *, timeout_s=1500.0):
    """Block until the instance's status is 'available', then hand back that describe record."""
    inst = _poll(lambda: _instance(rds, inst_id),
                 lambda i: i is not None and i.get("DBInstanceStatus") == "available",
                 timeout_s=timeout_s, interval_s=2)
    assert inst is not None, f"instance {inst_id} disappeared before reaching 'available'"
    assert inst["DBInstanceStatus"] == "available", (
        f"instance {inst_id} was still {inst['DBInstanceStatus']!r} after {timeout_s}s, "
        f"not 'available'")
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
    """Build a subnet group spanning the run's shared VPC; torn down once no instance needs it."""
    name = ctx.unique_name("sim2real-net-dbsg-")
    client.create_db_subnet_group(
        DBSubnetGroupName=name,
        DBSubnetGroupDescription="sim2real snapshot-tag-copy subnets",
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
# ----- setup helpers above; the check body follows -----


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """With CopyTagsToSnapshot on, a manual snapshot taken without Tags carries the instance's tags.
    """
    rds = ctx.client("rds")
    inst_id = ctx.unique_name("sim2real-behav-inst-")
    marker = {"Key": "sim2real-cost-centre", "Value": "c-42"}
    rds.create_db_instance(
        DBInstanceIdentifier=inst_id, Engine="postgres", DBInstanceClass="db.t3.micro",
        AllocatedStorage=20, MasterUsername=_USER, MasterUserPassword=_PASS,
        BackupRetentionPeriod=0, DeletionProtection=False, CopyTagsToSnapshot=True,
        Tags=_TAGS + [marker], DBSubnetGroupName=_network_db_subnet_group(ctx, rds),
        PubliclyAccessible=False,
    )
    ctx.on_cleanup(lambda: _delete_instance(rds, inst_id))
    inst = _wait_instance_available(rds, inst_id)
    assert inst["CopyTagsToSnapshot"] is True, f"CopyTagsToSnapshot read back {inst['CopyTagsToSnapshot']!r}"
    snap_id = ctx.unique_name("sim2real-behav-snap-")
    rds.create_db_snapshot(DBInstanceIdentifier=inst_id, DBSnapshotIdentifier=snap_id)
    ctx.on_cleanup(lambda: _delete_snapshot(rds, snap_id))
    snap = _poll(lambda: rds.describe_db_snapshots(DBSnapshotIdentifier=snap_id)["DBSnapshots"][0],
                 lambda s: s["Status"] == "available", timeout_s=1500, interval_s=2)
    tags = rds.list_tags_for_resource(ResourceName=snap["DBSnapshotArn"])["TagList"]
    assert marker in tags, f"snapshot {snap_id} tags are {tags!r}; the instance tag {marker!r} was not copied"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
