"""cluster-snapshot-describe-echoes-retention-and-tags-given-at-create."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cluster-snapshot-describe-echoes-retention-and-tags-given-at-create"
GROUP = "snapshots"
SERVICES = ["redshift"]

_SMALL_NODES = ("ra3.large", "ra3.xlplus")
_CLUSTER_GONE = "ClusterNotFound"
_SNAPSHOT_GONE = "ClusterSnapshotNotFound"
_CLUSTER_DEFAULT_RETENTION = 4
_SNAPSHOT_RETENTION = 9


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
        CidrBlock="10.42.0.0/16", TagSpecifications=[{"ResourceType": "vpc", "Tags": label}]
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _retry_dependency(lambda: ec2.delete_vpc(VpcId=vpc), "vpc"))
    subnet = ec2.create_subnet(
        VpcId=vpc,
        CidrBlock="10.42.1.0/24",
        AvailabilityZone=usable[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": label}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _retry_dependency(lambda: ec2.delete_subnet(SubnetId=subnet), "subnet"))
    group = ctx.unique_name("sim2real-snapmem-sng-")
    rs.create_cluster_subnet_group(
        ClusterSubnetGroupName=group,
        Description="sim2real snapshot members",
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


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A manual snapshot's describe returns the identifiers, retention and tags its create set,
    the snapshot's own retention overriding the cluster default, which stays as it was.

    Reference: https://docs.aws.amazon.com/redshift/latest/mgmt/working-with-snapshots.html
    Reference: https://docs.aws.amazon.com/redshift/latest/APIReference/API_CreateClusterSnapshot.html
    """
    rs = ctx.client("redshift")
    node, zones = _small_node(rs)
    group = _subnet_group(ctx, rs, zones)

    cluster_id = ctx.unique_name("sim2real-snapmem-")
    ctx.on_cleanup(lambda: _drop_cluster(rs, cluster_id))
    rs.create_cluster(
        ClusterIdentifier=cluster_id,
        ClusterType="single-node",
        NodeType=node,
        MasterUsername="snapadmin",
        MasterUserPassword="Snapshot1Members",
        ClusterSubnetGroupName=group,
        PubliclyAccessible=False,
        AutomatedSnapshotRetentionPeriod=1,
        ManualSnapshotRetentionPeriod=_CLUSTER_DEFAULT_RETENTION,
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

    snapshot_id = ctx.unique_name("sim2real-snapmem-s-")
    given_tags = {"sim2real": snapshot_id, "snapshot-purpose": "member-echo"}
    ctx.on_cleanup(lambda: _drop_snapshot(rs, snapshot_id))
    rs.create_cluster_snapshot(
        SnapshotIdentifier=snapshot_id,
        ClusterIdentifier=cluster_id,
        ManualSnapshotRetentionPeriod=_SNAPSHOT_RETENTION,
        Tags=[{"Key": k, "Value": v} for k, v in given_tags.items()],
    )
    snap = _poll(
        lambda: _snapshot(rs, snapshot_id),
        lambda s: s is not None and s["Status"] != "creating",
        "snapshot creation",
        900,
        ctx,
    )
    assert snap["Status"] == "available", f"the snapshot settled in {snap['Status']!r}"

    assert snap["SnapshotIdentifier"] == snapshot_id, (
        f"SnapshotIdentifier read back as {snap['SnapshotIdentifier']!r}"
    )
    assert snap["ClusterIdentifier"] == cluster_id, (
        f"ClusterIdentifier read back as {snap['ClusterIdentifier']!r}"
    )
    assert snap["SnapshotType"] == "manual", f"SnapshotType read back as {snap['SnapshotType']!r}"
    assert snap["ManualSnapshotRetentionPeriod"] == _SNAPSHOT_RETENTION, (
        f"ManualSnapshotRetentionPeriod read back as {snap['ManualSnapshotRetentionPeriod']!r}, "
        f"expected the {_SNAPSHOT_RETENTION} the create gave, not the cluster default "
        f"{_CLUSTER_DEFAULT_RETENTION}"
    )
    remaining = snap["ManualSnapshotRemainingDays"]
    assert 0 < remaining <= _SNAPSHOT_RETENTION, (
        f"a snapshot kept {_SNAPSHOT_RETENTION} days reports {remaining!r} days remaining"
    )
    read_tags = {t["Key"]: t["Value"] for t in snap["Tags"]}
    assert read_tags == given_tags, f"Tags read back as {read_tags!r}, expected {given_tags!r}"

    by_tag = [
        s["SnapshotIdentifier"]
        for page in rs.get_paginator("describe_cluster_snapshots").paginate(
            TagKeys=["sim2real"], TagValues=[snapshot_id]
        )
        for s in page["Snapshots"]
    ]
    assert by_tag == [snapshot_id], (
        f"the snapshot listed by its tag value as {len(by_tag)} entr(y/ies) {by_tag!r}"
    )

    cluster = rs.describe_clusters(ClusterIdentifier=cluster_id)["Clusters"][0]
    assert cluster["ManualSnapshotRetentionPeriod"] == _CLUSTER_DEFAULT_RETENTION, (
        f"the cluster's manual retention default became {cluster['ManualSnapshotRetentionPeriod']!r} "
        f"after the snapshot, expected {_CLUSTER_DEFAULT_RETENTION}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
