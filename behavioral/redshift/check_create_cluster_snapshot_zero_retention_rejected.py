"""create-cluster-snapshot-zero-retention-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-cluster-snapshot-zero-retention-rejected"
GROUP = "snapshots"
SERVICES = ["redshift"]

_SMALL_NODES = ("ra3.large", "ra3.xlplus")
_CLUSTER_GONE = "ClusterNotFound"
_SNAPSHOT_GONE = "ClusterSnapshotNotFound"


def _budget_s(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 10.0))


def _poll(read, done, what: str, cap_s: float, ctx=None):
    """Read until ``done(value)``; raise naming the last value when the deadline passes."""
    limit = _budget_s(ctx, cap_s) if ctx is not None else cap_s
    deadline = time.monotonic() + limit
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: still {value!r} after {limit:.0f}s")
        time.sleep(pause)
        # Clusters take minutes to change state; backing off keeps the read count small.
        pause = min(pause * 1.5, 20.0)


def _refusal(fn):
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _teardown(undo, *gone_codes: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone_codes:
                return
            raise

    return run_undo


def _retry_dependency(undo, what: str) -> None:
    """Delete a network piece whose dependants AWS may still be releasing, with backoff."""
    delay = 2.0
    for attempt in range(10):
        try:
            undo()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code.endswith("NotFound") or code.endswith("NotFoundFault"):
                return
            if code not in ("DependencyViolation", "InvalidClusterSubnetGroupStateFault") or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 30.0)
    raise AssertionError(f"{what} could not be deleted")


def _small_node(rs):
    """The smallest single-node RA3 type this region orders, with the zones that offer it."""
    zones: dict[str, set] = {}
    for page in rs.get_paginator("describe_orderable_cluster_options").paginate():
        for opt in page["OrderableClusterOptions"]:
            if opt["NodeType"] in _SMALL_NODES and opt["ClusterType"] == "single-node":
                zones.setdefault(opt["NodeType"], set()).update(
                    z["Name"] for z in opt["AvailabilityZones"]
                )
    for node in _SMALL_NODES:
        if zones.get(node):
            return node, sorted(zones[node])
    raise AssertionError(f"none of {_SMALL_NODES} is orderable as single-node here: {zones!r}")


def _subnet_group(ctx, rs, zones):
    ec2 = ctx.client("ec2")
    live = {
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
    }
    usable = [z for z in zones if z in live]
    assert usable, f"no available zone offers the node type; offered={zones!r} live={sorted(live)!r}"
    label = [{"Key": "sim2real", "Value": CHECK}]
    vpc = ec2.create_vpc(
        CidrBlock="10.44.0.0/16", TagSpecifications=[{"ResourceType": "vpc", "Tags": label}]
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _retry_dependency(lambda: ec2.delete_vpc(VpcId=vpc), "vpc"))
    subnet = ec2.create_subnet(
        VpcId=vpc,
        CidrBlock="10.44.1.0/24",
        AvailabilityZone=usable[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": label}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _retry_dependency(lambda: ec2.delete_subnet(SubnetId=subnet), "subnet"))
    group = ctx.unique_name("sim2real-snapret-sng-")
    rs.create_cluster_subnet_group(
        ClusterSubnetGroupName=group,
        Description="sim2real snapshot retention",
        SubnetIds=[subnet],
        Tags=label,
    )
    ctx.on_cleanup(
        lambda: _retry_dependency(
            lambda: rs.delete_cluster_subnet_group(ClusterSubnetGroupName=group), "subnet group"
        )
    )
    return group


def _cluster_status(rs, cluster_id):
    try:
        return rs.describe_clusters(ClusterIdentifier=cluster_id)["Clusters"][0]["ClusterStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == _CLUSTER_GONE:
            return None
        raise


def _drop_cluster(rs, cluster_id) -> None:
    """Delete the cluster once it accepts a delete, then wait until it is gone."""
    _poll(
        lambda: _cluster_status(rs, cluster_id),
        lambda s: s in (None, "available", "deleting"),
        f"cluster {cluster_id} settling before delete",
        900,
    )
    _teardown(
        lambda: rs.delete_cluster(ClusterIdentifier=cluster_id, SkipFinalClusterSnapshot=True),
        _CLUSTER_GONE,
    )()
    _poll(lambda: _cluster_status(rs, cluster_id), lambda s: s is None, "cluster deletion", 1200)


def _snapshot(rs, snapshot_id):
    try:
        return rs.describe_cluster_snapshots(SnapshotIdentifier=snapshot_id)["Snapshots"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == _SNAPSHOT_GONE:
            return None
        raise


def _drop_snapshot(rs, snapshot_id) -> None:
    """A creating snapshot refuses deletion, so wait for it to settle first."""
    _poll(
        lambda: _snapshot(rs, snapshot_id),
        lambda s: s is None or s["Status"] != "creating",
        f"snapshot {snapshot_id} settling before delete",
        900,
    )
    _teardown(lambda: rs.delete_cluster_snapshot(SnapshotIdentifier=snapshot_id), _SNAPSHOT_GONE)()


def _manual_ids(rs, cluster_id):
    return [
        s["SnapshotIdentifier"]
        for page in rs.get_paginator("describe_cluster_snapshots").paginate(
            ClusterIdentifier=cluster_id, SnapshotType="manual"
        )
        for s in page["Snapshots"]
    ]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateClusterSnapshot refuses a manual retention of 0 days and creates no snapshot, while
    the same request with its legal neighbour of 1 day creates the snapshot under that id.

    Reference: https://docs.aws.amazon.com/redshift/latest/APIReference/API_CreateClusterSnapshot.html
    """
    rs = ctx.client("redshift")
    node, zones = _small_node(rs)
    group = _subnet_group(ctx, rs, zones)

    cluster_id = ctx.unique_name("sim2real-snapret-")
    ctx.on_cleanup(lambda: _drop_cluster(rs, cluster_id))
    rs.create_cluster(
        ClusterIdentifier=cluster_id,
        ClusterType="single-node",
        NodeType=node,
        MasterUsername="retadmin",
        MasterUserPassword="Snapshot1Retention",
        ClusterSubnetGroupName=group,
        PubliclyAccessible=False,
        AutomatedSnapshotRetentionPeriod=1,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    status = _poll(
        lambda: _cluster_status(rs, cluster_id),
        lambda s: s != "creating",
        "cluster creation",
        1200,
        ctx,
    )
    assert status == "available", f"the cluster settled in {status!r}, expected 'available'"

    snapshot_id = ctx.unique_name("sim2real-snapret-s-")
    ctx.on_cleanup(lambda: _drop_snapshot(rs, snapshot_id))
    request = dict(
        SnapshotIdentifier=snapshot_id,
        ClusterIdentifier=cluster_id,
        Tags=[{"Key": "sim2real", "Value": snapshot_id}],
    )
    got = _refusal(lambda: rs.create_cluster_snapshot(ManualSnapshotRetentionPeriod=0, **request))
    assert got == ("InvalidRetentionPeriodFault", "Retention period cannot be 0 or less than -1."), (
        f"a manual retention of 0 days was answered {got!r}"
    )
    left = _manual_ids(rs, cluster_id)
    assert left == [], f"the refused create left manual snapshot(s) {left!r} on the cluster"

    made = rs.create_cluster_snapshot(ManualSnapshotRetentionPeriod=1, **request)["Snapshot"]
    assert made["SnapshotIdentifier"] == snapshot_id, (
        f"the 1-day create answered SnapshotIdentifier {made['SnapshotIdentifier']!r}"
    )
    listed = _poll(
        lambda: _manual_ids(rs, cluster_id),
        lambda ids: ids != [],
        "the 1-day snapshot listing",
        120,
        ctx,
    )
    assert listed == [snapshot_id], f"the cluster then listed manual snapshots {listed!r}"
    kept = _snapshot(rs, snapshot_id)
    assert kept["ManualSnapshotRetentionPeriod"] == 1, (
        f"the accepted snapshot reads retention {kept['ManualSnapshotRetentionPeriod']!r}, expected 1"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
