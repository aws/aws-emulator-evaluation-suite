"""node-configuration-options-for-a-deleted-snapshot-rejected."""
from __future__ import annotations

import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "node-configuration-options-for-a-deleted-snapshot-rejected"
GROUP = "snapshots"
SERVICES = ["redshift"]

NODE_TYPE = "ra3.large"
MODES = {"standard", "high-performance"}
VPC_CIDR = "10.72.0.0/16"
SUBNET_CIDR = "10.72.8.0/24"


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


def _status(rs, cid: str):
    """The cluster's status, or None once DescribeClusters answers ClusterNotFound."""
    try:
        return rs.describe_clusters(ClusterIdentifier=cid)["Clusters"][0]["ClusterStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ClusterNotFound":
            return None
        raise


def _await_status(ctx, rs, cid: str, want: str | None) -> None:
    """Poll until the cluster's status is ``want`` (None: until it no longer exists)."""
    end = _deadline(ctx, 240, 600)
    pause = 2.0
    while True:
        status = _status(rs, cid)
        if status == want:
            return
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
    if _status(rs, cid) not in (None, "deleting"):
        _start_delete(rs, cid)
    _await_status(ctx, rs, cid, None)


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


def _options(rs, snapshot: str, filters: list | None = None) -> list[tuple]:
    """Every (NodeType, NumberOfNodes, Mode) the restore of ``snapshot`` is offered, all pages."""
    kwargs = {"ActionType": "restore-cluster", "SnapshotIdentifier": snapshot}
    if filters:
        kwargs["Filters"] = filters
    rows = []
    for page in rs.get_paginator("describe_node_configuration_options").paginate(**kwargs):
        for opt in page["NodeConfigurationOptionList"]:
            rows.append((opt["NodeType"], opt["NumberOfNodes"], opt.get("Mode")))
    return rows


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Restore options for a live manual snapshot list the source's node type beside others, a NodeType
    filter on the source's type keeps exactly that type's rows, and once the snapshot is deleted the same request is refused as
    ClusterSnapshotNotFound.
    """
    rs = ctx.client("redshift")
    ec2 = ctx.client("ec2")
    cluster = ctx.unique_name("sim2real-behav-rs-nco-")
    snapshot = ctx.unique_name("sim2real-behav-rs-ncs-")
    group = ctx.unique_name("sim2real-behav-rs-ncg-")
    tag = [{"Key": "sim2real", "Value": "redshift-node-options"}]
    spec = lambda kind: [{"ResourceType": kind, "Tags": [dict(t) for t in tag]}]  # noqa: E731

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

    vpc = ec2.create_vpc(CidrBlock=VPC_CIDR, TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _gone(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    subnet = ec2.create_subnet(
        VpcId=vpc, CidrBlock=SUBNET_CIDR, AvailabilityZone=live[-1], TagSpecifications=spec("subnet")
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _drop_subnet(ctx, ec2, subnet))
    rs.create_cluster_subnet_group(
        ClusterSubnetGroupName=group, Description="sim2real node options subnet group",
        SubnetIds=[subnet], Tags=tag,
    )
    ctx.on_cleanup(
        lambda: _gone(
            lambda: rs.delete_cluster_subnet_group(ClusterSubnetGroupName=group),
            "ClusterSubnetGroupNotFoundFault",
        )
    )

    rs.create_cluster(
        ClusterIdentifier=cluster, ClusterType="single-node", NodeType=NODE_TYPE,
        MasterUsername="reportowner", MasterUserPassword=f"Pw{secrets.token_hex(10)}4K",
        ClusterSubnetGroupName=group, PubliclyAccessible=False, Tags=tag,
    )
    ctx.on_cleanup(lambda: _drop_cluster(ctx, rs, cluster))
    _await_status(ctx, rs, cluster, "available")

    rs.create_cluster_snapshot(SnapshotIdentifier=snapshot, ClusterIdentifier=cluster, Tags=tag)
    ctx.on_cleanup(
        lambda: _gone(
            lambda: rs.delete_cluster_snapshot(SnapshotIdentifier=snapshot), "ClusterSnapshotNotFound"
        )
    )
    end = _deadline(ctx, 600, 300)
    pause = 2.0
    while True:
        state = rs.describe_cluster_snapshots(SnapshotIdentifier=snapshot)["Snapshots"][0]["Status"]
        if state == "available":
            break
        if time.monotonic() > end:
            raise AssertionError(f"snapshot stayed {state!r}, never available")
        time.sleep(pause)
        pause = min(pause * 2, 30.0)  # poll-interval: this changes state over minutes
    # The options are read from the snapshot alone; the cluster is not needed past this point.
    _start_delete(rs, cluster)

    every = _options(rs, snapshot)
    assert every, "restore options for an available manual snapshot came back empty"
    bad = [r for r in every if not (isinstance(r[0], str) and r[0] and r[1] >= 1)]
    assert not bad, f"options without a node type or with fewer than one node: {bad!r}"
    odd = [r for r in every if r[2] is not None and r[2] not in MODES]
    assert not odd, f"options with a Mode outside {sorted(MODES)!r}: {odd!r}"

    types = {r[0] for r in every}
    assert NODE_TYPE in types, f"restore options list node types {sorted(types)!r}, not the source's {NODE_TYPE}"
    others = types - {NODE_TYPE}
    assert others, f"restore options list only {sorted(types)!r}; expected other node types beside {NODE_TYPE}"

    kept = _options(rs, snapshot, [{"Name": "NodeType", "Operator": "in", "Values": [NODE_TYPE]}])
    assert {r[0] for r in kept} == {NODE_TYPE}, (
        f"NodeType in [{NODE_TYPE}] kept node types {sorted({r[0] for r in kept})!r}"
    )
    expected = sorted(r for r in every if r[0] == NODE_TYPE)
    assert sorted(kept) == expected and len(kept) < len(every), (
        f"NodeType in [{NODE_TYPE}] kept {sorted(kept)!r}, expected the unfiltered rows of that type {expected!r}"
    )

    rs.delete_cluster_snapshot(SnapshotIdentifier=snapshot)
    end = _deadline(ctx, 120, 120)
    while True:
        try:
            state = rs.describe_cluster_snapshots(SnapshotIdentifier=snapshot)["Snapshots"][0]["Status"]
        except ClientError as exc:
            err = exc.response["Error"]
            got = (err["Code"], err["Message"])
            break
        if time.monotonic() > end:
            raise AssertionError(f"the deleted snapshot still reads as {state!r}")
        time.sleep(2)
    assert got == ("ClusterSnapshotNotFound", f"Snapshot {snapshot} not found."), (
        f"reading the deleted snapshot gave {got!r}"
    )
    code, message = _refusal(
        lambda: rs.describe_node_configuration_options(
            ActionType="restore-cluster", SnapshotIdentifier=snapshot
        )
    )
    # This operation words its not-found message differently from DescribeClusterSnapshots.
    assert (code, message) == ("ClusterSnapshotNotFound", f"Snapshot not found: {snapshot}"), (
        f"restore options for the deleted snapshot gave {(code, message)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
