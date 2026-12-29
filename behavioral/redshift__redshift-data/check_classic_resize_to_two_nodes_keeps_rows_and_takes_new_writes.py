"""classic-resize-to-two-nodes-keeps-rows-and-takes-new-writes."""
from __future__ import annotations

import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "classic-resize-to-two-nodes-keeps-rows-and-takes-new-writes"
GROUP = "resize"
SERVICES = ["redshift", "redshift-data"]

NODE = "ra3.large"
ADMIN = "resizeowner"
DATABASE = "resizedb"
_SETTLED = ("available", "incompatible-network", "incompatible-parameters", "insufficient-capacity",
            "hardware-failure")
_ROWS = [(1, "north"), (2, "south"), (3, "east")]


def _code(exc: ClientError) -> str:
    return exc.response.get("Error", {}).get("Code", "")


def _wait(ctx, read, done, *, cap_s: float, what: str):
    """Re-read until ``done``; back off from 2 s, bounded by ``cap_s`` and the time the run has left."""
    left = ctx.time_left()
    left = 1800.0 if left is None else left
    deadline = time.monotonic() + max(5.0, min(cap_s, left - 30.0))
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"gave up waiting for {what}; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 30.0)


def _cluster(rs, cid):
    try:
        return rs.describe_clusters(ClusterIdentifier=cid)["Clusters"][0]
    except ClientError as exc:
        if _code(exc) == "ClusterNotFound":
            return None
        raise


def _settled(ctx, rs, cid, what):
    got = _wait(ctx, lambda: _cluster(rs, cid),
                lambda c: c is not None and c["ClusterStatus"] in _SETTLED,
                cap_s=1500.0, what=what)
    assert got["ClusterStatus"] == "available", f"{what}: settled at {got['ClusterStatus']!r}"
    return got


def _discard_cluster(ctx, rs, cid) -> None:
    """Delete without a final snapshot once the cluster is idle, then wait until it is gone."""
    pause = 2.0
    for attempt in range(10):
        try:
            rs.delete_cluster(ClusterIdentifier=cid, SkipFinalClusterSnapshot=True)
            break
        except ClientError as exc:
            if _code(exc) == "ClusterNotFound":
                return
            if _code(exc) != "InvalidClusterState" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 60.0)
    _wait(ctx, lambda: _cluster(rs, cid), lambda c: c is None, cap_s=1500.0,
          what=f"cluster {cid} to be deleted")


def _discard_subnet_group(rs, name) -> None:
    try:
        rs.delete_cluster_subnet_group(ClusterSubnetGroupName=name)
    except ClientError as exc:
        if _code(exc) != "ClusterSubnetGroupNotFoundFault":
            raise


def _discard_group(ec2, gid) -> None:
    """Delete a security group once a deleted cluster's interfaces have let go of it."""
    pause = 2.0
    for attempt in range(10):
        try:
            ec2.delete_security_group(GroupId=gid)
            return
        except ClientError as exc:
            if _code(exc) == "InvalidGroup.NotFound":
                return
            if _code(exc) != "DependencyViolation" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 90.0)


def _sql(ctx, data, cid, sql):
    """Run one statement through the Data API and return its description once it FINISHED."""
    sid = data.execute_statement(ClusterIdentifier=cid, Database=DATABASE, DbUser=ADMIN, Sql=sql)["Id"]
    assert isinstance(sid, str) and len(sid) >= 32, f"ExecuteStatement returned id {sid!r}"
    done = _wait(ctx, lambda: data.describe_statement(Id=sid),
                 lambda d: d["Status"] in ("FINISHED", "FAILED", "ABORTED"),
                 cap_s=300.0, what=f"statement {sql!r}")
    assert done["Status"] == "FINISHED", f"{sql!r} ended {done['Status']!r}: {done.get('Error')!r}"
    return done


def _rows(data, sid):
    pages = data.get_paginator("get_statement_result").paginate(Id=sid)
    return [[next(iter(f.values())) for f in rec] for page in pages for rec in page["Records"]]


def _resize(rs, cid):
    """Start the classic resize; the backup a new cluster is still taking holds it off, bounded."""
    pause = 2.0
    for attempt in range(10):
        try:
            return rs.resize_cluster(ClusterIdentifier=cid, ClusterType="multi-node", NodeType=NODE,
                                     NumberOfNodes=2, Classic=True)["Cluster"]
        except ClientError as exc:
            if _code(exc) != "InvalidClusterState" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 60.0)
    raise AssertionError("resize retries exhausted")


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "dp:api", "plane:control",
      "plane:data")
def run(ctx) -> None:
    """A classic resize from one node to two succeeds, the cluster and its SQL view both report two
    nodes, rows written before the resize read back unchanged, and the cluster takes new writes.

    Reference: https://docs.aws.amazon.com/redshift/latest/mgmt/resizing-cluster.html
    Reference: https://docs.aws.amazon.com/redshift/latest/APIReference/API_ResizeCluster.html
    """
    rs = ctx.client("redshift")
    ec2 = ctx.client("ec2")
    data = ctx.client("redshift-data")
    net = ctx.network()
    marker = [{"Key": "sim2real", "Value": CHECK}]

    gid = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-rs-resize-"), VpcId=net.vpc_id,
        Description="sim2real resize cluster group",
        TagSpecifications=[{"ResourceType": "security-group", "Tags": marker}],
    )["GroupId"]
    ctx.on_cleanup(lambda g=gid: _discard_group(ec2, g))

    offered = {
        z["Name"]
        for page in rs.get_paginator("describe_orderable_cluster_options").paginate(NodeType=NODE)
        for opt in page["OrderableClusterOptions"]
        for z in opt.get("AvailabilityZones", [])
    }
    subnets = [net.subnets[az] for az in net.availability_zones if az in offered]
    assert subnets, f"no subnet of the network sits in a zone offering {NODE}: {sorted(offered)!r}"
    subnet_group = ctx.unique_name("sim2real-rs-resize-net-").lower()
    rs.create_cluster_subnet_group(ClusterSubnetGroupName=subnet_group, SubnetIds=subnets,
                                   Description="sim2real resize subnets", Tags=marker)
    ctx.on_cleanup(lambda n=subnet_group: _discard_subnet_group(rs, n))

    cid = ctx.unique_name("sim2real-rs-resize-").lower()
    rs.create_cluster(
        ClusterIdentifier=cid, ClusterType="single-node", NodeType=NODE, MasterUsername=ADMIN,
        MasterUserPassword="Rz" + secrets.token_hex(10) + "K3", DBName=DATABASE,
        PubliclyAccessible=False, ClusterSubnetGroupName=subnet_group, VpcSecurityGroupIds=[gid],
        Tags=marker,
    )
    ctx.on_cleanup(lambda c=cid: _discard_cluster(ctx, rs, c))
    before = _settled(ctx, rs, cid, f"cluster {cid}")
    assert before["NumberOfNodes"] == 1, f"a single-node cluster reports {before['NumberOfNodes']!r} nodes"

    _sql(ctx, data, cid, "CREATE TABLE regions (id INT, label VARCHAR(16))")
    values = ", ".join(f"({i}, '{label}')" for i, label in _ROWS)
    _sql(ctx, data, cid, f"INSERT INTO regions VALUES {values}")
    nodes_sql = "SELECT COUNT(DISTINCT node) FROM stv_slices"
    one = _rows(data, _sql(ctx, data, cid, nodes_sql)["Id"])
    assert one == [[1]], f"before the resize stv_slices spans {one!r} nodes, expected [[1]]"

    started = _resize(rs, cid)
    assert started["ClusterIdentifier"] == cid, f"ResizeCluster answered for {started['ClusterIdentifier']!r}"
    resize = _wait(ctx, lambda: rs.describe_resize(ClusterIdentifier=cid),
                   lambda r: r["Status"] in ("SUCCEEDED", "FAILED"),
                   cap_s=1500.0, what=f"the resize of {cid}")
    assert resize["Status"] == "SUCCEEDED", f"the resize ended {resize['Status']!r}: {resize.get('Message')!r}"
    assert (resize["ResizeType"], resize["TargetNumberOfNodes"]) == ("ClassicResize", 2), (
        f"DescribeResize reports {resize['ResizeType']!r} to {resize['TargetNumberOfNodes']!r} nodes"
    )
    after = _settled(ctx, rs, cid, f"cluster {cid} after the resize")
    assert after["NumberOfNodes"] == 2, f"after the resize the cluster reports {after['NumberOfNodes']!r} nodes"

    two = _rows(data, _sql(ctx, data, cid, nodes_sql)["Id"])
    assert two == [[2]], f"after the resize stv_slices spans {two!r} nodes, expected [[2]]"
    kept = _rows(data, _sql(ctx, data, cid, "SELECT id, label FROM regions ORDER BY id")["Id"])
    assert kept == [list(r) for r in _ROWS], f"rows after the resize read {kept!r}, expected {_ROWS!r}"

    _sql(ctx, data, cid, "INSERT INTO regions VALUES (4, 'west')")
    total = _rows(data, _sql(ctx, data, cid, "SELECT COUNT(*), MAX(id) FROM regions")["Id"])
    assert total == [[4, 4]], f"after a write on the resized cluster the table reads {total!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
