"""restore-from-cluster-snapshot-rebuilds-the-cluster-after-its-source-is-deleted."""
from __future__ import annotations

import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "restore-from-cluster-snapshot-rebuilds-the-cluster-after-its-source-is-deleted"
GROUP = "snapshots"
SERVICES = ["redshift"]

NODE_TYPE = "ra3.large"
DB_NAME = "ordersdb"
DB_PORT = 5441
VPC_CIDR = "10.71.0.0/16"
SUBNET_CIDR = "10.71.4.0/24"


def _deadline(ctx, reserve_s: float, floor_s: float) -> float:
    """A monotonic deadline inside the check's remaining budget, never shorter than floor_s."""
    left = ctx.time_left()
    span = floor_s if left is None else max(floor_s, left - reserve_s)
    return time.monotonic() + span


def _gone(fn, code: str) -> None:
    """Run a delete; only the resource's own not-found code means it is already gone."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != code:
            raise


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refusal fn() raises; a success is itself a failure."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call succeeded: {got!r}")


def _cluster(rs, cid: str):
    """The cluster's description, or None once DescribeClusters answers ClusterNotFound."""
    try:
        return rs.describe_clusters(ClusterIdentifier=cid)["Clusters"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ClusterNotFound":
            return None
        raise


def _state(rs, cid: str):
    """The cluster's status, or None once it no longer exists."""
    seen = _cluster(rs, cid)
    return None if seen is None else seen["ClusterStatus"]


def _await_cluster(ctx, rs, cid: str, want: str | None) -> dict | None:
    """Poll until the cluster's status is ``want`` (None: until it no longer exists)."""
    end = _deadline(ctx, 240, 600)
    pause = 2.0
    while True:
        seen = _cluster(rs, cid)
        status = None if seen is None else seen["ClusterStatus"]
        if status == want:
            return seen
        if time.monotonic() > end:
            raise AssertionError(f"cluster {cid} stayed at status {status!r}, waited for {want!r}")
        time.sleep(pause)
        pause = min(pause * 2, 30.0)  # poll-interval: a cluster changes state over minutes


def _start_delete(rs, cid: str) -> None:
    """DeleteCluster without a final snapshot, re-sent while the cluster is still busy."""
    pause = 2.0
    for attempt in range(10):
        try:
            rs.delete_cluster(ClusterIdentifier=cid, SkipFinalClusterSnapshot=True)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ClusterNotFound":
                return
            # A cluster that is creating, finishing a snapshot or already deleting refuses this.
            if code != "InvalidClusterState" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 60.0)  # poll-interval: a running cluster operation lasts minutes


def _drop_cluster(ctx, rs, cid: str) -> None:
    """Delete the cluster and wait until DescribeClusters no longer knows it."""
    if _state(rs, cid) not in (None, "deleting"):
        _start_delete(rs, cid)
    _await_cluster(ctx, rs, cid, None)


def _drop_subnet(ctx, ec2, subnet: str) -> None:
    """Delete the subnet once the cluster network interfaces placed in it are released."""
    end = _deadline(ctx, 10, 300)
    pause = 2.0
    while ec2.describe_network_interfaces(
        Filters=[{"Name": "subnet-id", "Values": [subnet]}]
    )["NetworkInterfaces"]:
        if time.monotonic() > end:
            raise AssertionError(f"network interfaces stayed in subnet {subnet} after the clusters left")
        time.sleep(pause)
        pause = min(pause * 2, 30.0)  # poll-interval: interfaces are released over minutes
    _gone(lambda: ec2.delete_subnet(SubnetId=subnet), "InvalidSubnetID.NotFound")


def _network(ctx, ec2, rs, tag: list) -> tuple[str, str]:
    """A private VPC with one subnet where the node type is offered, wrapped in a subnet group."""
    zones = set()
    for page in rs.get_paginator("describe_orderable_cluster_options").paginate(NodeType=NODE_TYPE):
        for opt in page["OrderableClusterOptions"]:
            zones.update(z["Name"] for z in opt["AvailabilityZones"])
    live = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in zones
    )
    assert live, f"no available zone offers {NODE_TYPE}; offered in {sorted(zones)!r}"

    spec = lambda kind: [{"ResourceType": kind, "Tags": [{"Key": t["Key"], "Value": t["Value"]} for t in tag]}]  # noqa: E731
    vpc = ec2.create_vpc(CidrBlock=VPC_CIDR, TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _gone(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    subnet = ec2.create_subnet(
        VpcId=vpc, CidrBlock=SUBNET_CIDR, AvailabilityZone=live[0], TagSpecifications=spec("subnet")
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _drop_subnet(ctx, ec2, subnet))

    group = ctx.unique_name("sim2real-behav-rs-sng-")
    rs.create_cluster_subnet_group(
        ClusterSubnetGroupName=group, Description="sim2real restore subnet group",
        SubnetIds=[subnet], Tags=tag,
    )
    ctx.on_cleanup(
        lambda: _gone(
            lambda: rs.delete_cluster_subnet_group(ClusterSubnetGroupName=group),
            "ClusterSubnetGroupNotFoundFault",
        )
    )
    return vpc, group


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A manual snapshot restores into a new cluster that carries the source's node type, node count,
    database, user and port, even after the source cluster is deleted, and the restored cluster's
    deleted source stays unknown to DescribeClusters while the snapshot remains available.
    """
    rs = ctx.client("redshift")
    ec2 = ctx.client("ec2")
    source = ctx.unique_name("sim2real-behav-rs-src-")
    restored = ctx.unique_name("sim2real-behav-rs-rst-")
    snapshot = ctx.unique_name("sim2real-behav-rs-snap-")
    tag = [{"Key": "sim2real", "Value": "redshift-restore"}]
    db_user = "appowner"
    db_password = f"Pw{secrets.token_hex(10)}7Q"

    vpc, group = _network(ctx, ec2, rs, tag)

    rs.create_cluster(
        ClusterIdentifier=source, ClusterType="single-node", NodeType=NODE_TYPE,
        MasterUsername=db_user, MasterUserPassword=db_password, DBName=DB_NAME, Port=DB_PORT,
        ClusterSubnetGroupName=group, PubliclyAccessible=False, Tags=tag,
    )
    ctx.on_cleanup(lambda: _drop_cluster(ctx, rs, source))
    _await_cluster(ctx, rs, source, "available")

    rs.create_cluster_snapshot(SnapshotIdentifier=snapshot, ClusterIdentifier=source, Tags=tag)
    ctx.on_cleanup(
        lambda: _gone(
            lambda: rs.delete_cluster_snapshot(SnapshotIdentifier=snapshot), "ClusterSnapshotNotFound"
        )
    )
    end = _deadline(ctx, 900, 300)
    pause = 2.0
    while True:
        snap = rs.describe_cluster_snapshots(SnapshotIdentifier=snapshot)["Snapshots"][0]
        if snap["Status"] == "available":
            break
        if time.monotonic() > end:
            raise AssertionError(f"snapshot stayed {snap['Status']!r}, never available")
        time.sleep(pause)
        pause = min(pause * 2, 30.0)  # poll-interval: this changes state over minutes
    assert snap["SnapshotType"] == "manual", f"snapshot type {snap['SnapshotType']!r}, expected 'manual'"
    assert snap["ClusterIdentifier"] == source, (
        f"snapshot names cluster {snap['ClusterIdentifier']!r}, expected the source {source!r}"
    )

    # The restore must stand on the snapshot alone, so the source is deleted first.
    _start_delete(rs, source)

    out = rs.restore_from_cluster_snapshot(
        ClusterIdentifier=restored, SnapshotIdentifier=snapshot,
        ClusterSubnetGroupName=group, PubliclyAccessible=False,
    )["Cluster"]
    ctx.on_cleanup(lambda: _drop_cluster(ctx, rs, restored))
    assert out["ClusterIdentifier"] == restored, (
        f"restore answered for {out['ClusterIdentifier']!r}, expected {restored!r}"
    )

    got = _await_cluster(ctx, rs, restored, "available")
    want = {
        "NodeType": NODE_TYPE, "NumberOfNodes": 1, "DBName": DB_NAME, "MasterUsername": db_user,
        "ClusterSubnetGroupName": group, "VpcId": vpc, "PubliclyAccessible": False,
    }
    seen = {k: got.get(k) for k in want}
    assert seen == want, f"restored cluster carries {seen!r}, expected {want!r}"
    assert got["Endpoint"]["Port"] == DB_PORT, (
        f"restored endpoint port {got['Endpoint']['Port']!r}, expected the source port {DB_PORT}"
    )

    _await_cluster(ctx, rs, source, None)
    code, message = _refusal(lambda: rs.describe_clusters(ClusterIdentifier=source))
    assert (code, message) == ("ClusterNotFound", f"Cluster {source} not found."), (
        f"reading the deleted source cluster gave {(code, message)!r}"
    )
    members = {
        c["ClusterIdentifier"]
        for page in rs.get_paginator("describe_clusters").paginate()
        for c in page["Clusters"]
    }
    assert restored in members and source not in members, (
        f"cluster listing holds restored={restored in members}, source={source in members}; "
        "expected the restored cluster and not its deleted source"
    )

    left = rs.describe_cluster_snapshots(SnapshotIdentifier=snapshot)["Snapshots"][0]
    assert left["Status"] == "available", (
        f"the manual snapshot is {left['Status']!r} after its source cluster was deleted, expected 'available'"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
