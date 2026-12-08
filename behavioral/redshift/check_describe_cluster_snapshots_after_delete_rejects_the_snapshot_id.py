"""describe-cluster-snapshots-after-delete-rejects-the-snapshot-id."""
from __future__ import annotations

import ipaddress
import re
import secrets
import string
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-cluster-snapshots-after-delete-rejects-the-snapshot-id"
GROUP = "snapshot-state"
SERVICES = ["redshift"]

# Smallest single-node types first; the first one this Region orders is used.
_NODE_TYPES = ("ra3.large", "ra3.xlplus", "dc2.large")
_SNAPSHOT_ARN = re.compile(r"^arn:aws[a-z-]*:redshift:[a-z0-9-]+:\d{12}:snapshot:[a-z0-9-]+/[a-z0-9-]+$")
_CLUSTER_GONE = "ClusterNotFound"
_SNAPSHOT_GONE = "ClusterSnapshotNotFound"
_TAGS = [{"Key": "sim2real", "Value": CHECK}]


def _left(ctx, cap_s):
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 15.0))


def _poll(read, done, timeout_s, what):
    """Read until ``done`` holds; raise with the last value when ``timeout_s`` runs out."""
    deadline = time.monotonic() + timeout_s
    while True:
        seen = read()
        if done(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"gave up waiting for {what}; last saw {seen!r}")
        time.sleep(2)


def _refusal(fn):
    """(HTTP status, code, message) of the error ``fn`` raises; a success raises instead."""
    try:
        got = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return exc.response["ResponseMetadata"]["HTTPStatusCode"], err["Code"], err.get("Message")
    raise AssertionError(f"the call was expected to be refused, but returned {got!r}")


def _swallow(undo, code):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code:
                raise

    return run_undo


def _retry_while_busy(undo, codes, budget_s=600):
    """Delete once a dependency still being released lets go; not-found means already gone."""

    def run_undo():
        deadline = time.monotonic() + budget_s
        pause = 2.0
        for _ in range(10):
            try:
                undo()
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code in codes:
                    return
                if code not in ("DependencyViolation", "InvalidClusterSubnetGroupStateFault"):
                    raise
                if time.monotonic() > deadline:
                    raise
            time.sleep(pause)
            pause = min(pause * 2, 60.0)
        raise AssertionError("the delete was still blocked by a dependency after 10 attempts")

    return run_undo


def _orderable(rs):
    """(node type, its AZ names) for the first single-node type in _NODE_TYPES this Region orders."""
    zones = {}
    for page in rs.get_paginator("describe_orderable_cluster_options").paginate():
        for opt in page["OrderableClusterOptions"]:
            if opt["ClusterType"] == "single-node" and opt["NodeType"] in _NODE_TYPES:
                zones.setdefault(opt["NodeType"], set()).update(
                    z["Name"] for z in opt.get("AvailabilityZones", [])
                )
    for node_type in _NODE_TYPES:
        if zones.get(node_type):
            return node_type, sorted(zones[node_type])
    raise AssertionError(f"none of {_NODE_TYPES} is orderable single-node here: {zones!r}")


def _network(ctx, rs, zones):
    """A VPC, one subnet in a zone the node type is offered in, and a subnet group on it."""
    ec2 = ctx.client("ec2")
    up = {
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
    }
    usable = [z for z in zones if z in up]
    assert usable, f"no available zone offers the node type; offered {zones!r}, available {sorted(up)!r}"
    ec2_tags = [{"Key": "sim2real", "Value": CHECK}]

    block = ipaddress.IPv4Network((int(ipaddress.IPv4Address(10 << 24)) + (94 << 16), 16))
    vpc_id = ec2.create_vpc(
        CidrBlock=str(block), TagSpecifications=[{"ResourceType": "vpc", "Tags": ec2_tags}]
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_retry_while_busy(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), ("InvalidVpcID.NotFound",)))
    subnet_block = next(ipaddress.IPv4Network(block).subnets(new_prefix=24))
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id,
        CidrBlock=str(subnet_block),
        AvailabilityZone=usable[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": ec2_tags}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_retry_while_busy(
        lambda s=subnet_id: ec2.delete_subnet(SubnetId=s), ("InvalidSubnetID.NotFound",)
    ))
    group = ctx.unique_name("sim2real-snapgone-")
    rs.create_cluster_subnet_group(
        ClusterSubnetGroupName=group, Description="sim2real snapshot state", SubnetIds=[subnet_id], Tags=_TAGS
    )
    ctx.on_cleanup(_retry_while_busy(
        lambda g=group: rs.delete_cluster_subnet_group(ClusterSubnetGroupName=g),
        ("ClusterSubnetGroupNotFoundFault",),
    ))
    return group


def _cluster_status(rs, cluster_id):
    try:
        return rs.describe_clusters(ClusterIdentifier=cluster_id)["Clusters"][0]["ClusterStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == _CLUSTER_GONE:
            return None
        raise


def _drop_cluster(rs, cluster_id):
    """Delete the cluster without a final snapshot and wait until it is gone."""

    def run_undo():
        deadline = time.monotonic() + 900
        while True:
            try:
                rs.delete_cluster(ClusterIdentifier=cluster_id, SkipFinalClusterSnapshot=True)
                break
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == _CLUSTER_GONE:
                    return
                if code != "InvalidClusterState" or time.monotonic() > deadline:
                    raise
            time.sleep(10)  # poll-interval: a cluster mid-operation refuses delete for minutes
        _poll(lambda: _cluster_status(rs, cluster_id), lambda s: s is None, 1500, f"{cluster_id} to be gone")

    return run_undo


def _snapshot_status(rs, snapshot_id):
    return rs.describe_cluster_snapshots(SnapshotIdentifier=snapshot_id)["Snapshots"][0]["Status"]


def _manual_ids(rs, cluster_id):
    ids = []
    for page in rs.get_paginator("describe_cluster_snapshots").paginate(
        ClusterIdentifier=cluster_id, SnapshotType="manual"
    ):
        ids.extend(s["SnapshotIdentifier"] for s in page["Snapshots"])
    return ids


def _settle_snapshot(ctx, rs, snapshot_id):
    _poll(
        lambda: _snapshot_status(rs, snapshot_id),
        lambda s: s == "available",
        _left(ctx, 900),
        f"snapshot {snapshot_id} to be available",
    )


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Once DeleteClusterSnapshot removes a manual snapshot, DescribeClusterSnapshots by its id fails
    404 ClusterSnapshotNotFound, the cluster's listing drops it and a second delete fails not-found.
    """
    rs = ctx.client("redshift")
    node_type, zones = _orderable(rs)
    group = _network(ctx, rs, zones)

    cluster_id = ctx.unique_name("sim2real-snapgone-")
    alphabet = string.ascii_letters + string.digits
    db_password = "Aa1" + "".join(secrets.choice(alphabet) for _ in range(20))
    rs.create_cluster(
        ClusterIdentifier=cluster_id,
        ClusterType="single-node",
        NodeType=node_type,
        MasterUsername="checkadmin",
        MasterUserPassword=db_password,
        ClusterSubnetGroupName=group,
        PubliclyAccessible=False,
        AutomatedSnapshotRetentionPeriod=1,
        Tags=_TAGS,
    )
    ctx.on_cleanup(_drop_cluster(rs, cluster_id))
    _poll(
        lambda: _cluster_status(rs, cluster_id),
        lambda s: s == "available",
        _left(ctx, 1200),
        f"cluster {cluster_id} to be available",
    )

    snapshot_id = ctx.unique_name("sim2real-snapgone-s-")
    made = rs.create_cluster_snapshot(
        SnapshotIdentifier=snapshot_id, ClusterIdentifier=cluster_id, Tags=_TAGS
    )["Snapshot"]
    ctx.on_cleanup(_swallow(
        lambda s=snapshot_id: rs.delete_cluster_snapshot(SnapshotIdentifier=s), _SNAPSHOT_GONE
    ))
    assert made["SnapshotIdentifier"] == snapshot_id, f"CreateClusterSnapshot echoed {made!r}"
    _settle_snapshot(ctx, rs, snapshot_id)
    described = rs.describe_cluster_snapshots(SnapshotIdentifier=snapshot_id)["Snapshots"]
    assert [(s["SnapshotIdentifier"], s["ClusterIdentifier"], s["SnapshotType"]) for s in described] == [
        (snapshot_id, cluster_id, "manual")
    ], f"the snapshot read back by id as {described!r}"
    assert _SNAPSHOT_ARN.match(described[0]["SnapshotArn"]), (
        f"SnapshotArn has an unexpected shape: {described[0]['SnapshotArn']!r}"
    )
    assert snapshot_id in _manual_ids(rs, cluster_id), "the cluster's manual listing omits the snapshot"

    deleted = rs.delete_cluster_snapshot(SnapshotIdentifier=snapshot_id)["Snapshot"]
    assert deleted["SnapshotIdentifier"] == snapshot_id, f"DeleteClusterSnapshot echoed {deleted!r}"

    def by_id():
        try:
            return ("listed", _snapshot_status(rs, snapshot_id))
        except ClientError as exc:
            if exc.response["Error"]["Code"] == _SNAPSHOT_GONE:
                return ("gone", None)
            raise

    _poll(by_id, lambda r: r[0] == "gone", _left(ctx, 300), f"snapshot {snapshot_id} to stop resolving")
    expected = (404, _SNAPSHOT_GONE, f"Snapshot {snapshot_id} not found.")
    got = _refusal(lambda: rs.describe_cluster_snapshots(SnapshotIdentifier=snapshot_id))
    assert got == expected, f"DescribeClusterSnapshots on the deleted id answered {got!r}, expected {expected!r}"

    listed = _poll(
        lambda: _manual_ids(rs, cluster_id), lambda ids: snapshot_id not in ids, _left(ctx, 120),
        "the cluster's manual listing to drop the snapshot",
    )
    assert snapshot_id not in listed, f"the cluster still lists {snapshot_id!r}"

    again = _refusal(lambda: rs.delete_cluster_snapshot(SnapshotIdentifier=snapshot_id))
    # The delete path words the same refusal differently from the describe path.
    redelete = (404, _SNAPSHOT_GONE, f"ClusterSnapshot not found: {snapshot_id}")
    assert again == redelete, f"a second DeleteClusterSnapshot answered {again!r}, expected {redelete!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
