"""data-api-statement-on-a-renamed-clusters-old-identifier-rejected."""
from __future__ import annotations

import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "data-api-statement-on-a-renamed-clusters-old-identifier-rejected"
GROUP = "rename"
SERVICES = ["redshift", "redshift-data"]

NODE = "ra3.large"
ADMIN = "renameowner"
DATABASE = "renamedb"
_SETTLED = ("available", "incompatible-network", "incompatible-parameters", "insufficient-capacity",
            "hardware-failure")


def _code(exc: ClientError) -> str:
    return exc.response.get("Error", {}).get("Code", "")


def _refusal(fn):
    """(code, message) of the error ``fn`` raises; a call that succeeds fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return _code(exc), exc.response.get("Error", {}).get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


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


def _delete_either(ctx, rs, *ids) -> None:
    """Delete the cluster under whichever identifier it holds now, then wait until it is gone."""
    for cid in ids:
        pause = 2.0
        for attempt in range(10):
            try:
                rs.delete_cluster(ClusterIdentifier=cid, SkipFinalClusterSnapshot=True)
                break
            except ClientError as exc:
                if _code(exc) == "ClusterNotFound":
                    break
                if _code(exc) != "InvalidClusterState" or attempt == 9:
                    raise
            time.sleep(pause)
            pause = min(pause * 2, 60.0)
    _wait(ctx, lambda: [c for c in (_cluster(rs, i) for i in ids) if c is not None], lambda left: not left,
          cap_s=1500.0, what=f"clusters {ids!r} to be deleted")


def _delete_subnet_group(rs, name) -> None:
    try:
        rs.delete_cluster_subnet_group(ClusterSubnetGroupName=name)
    except ClientError as exc:
        if _code(exc) != "ClusterSubnetGroupNotFoundFault":
            raise


def _delete_group(ec2, gid) -> None:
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


def _statement(ctx, data, cid, sql):
    """Run one statement through the Data API and return its description once it FINISHED."""
    sid = data.execute_statement(ClusterIdentifier=cid, Database=DATABASE, DbUser=ADMIN, Sql=sql)["Id"]
    assert isinstance(sid, str) and len(sid) >= 32, f"ExecuteStatement returned id {sid!r}"
    done = _wait(ctx, lambda: data.describe_statement(Id=sid),
                 lambda d: d["Status"] in ("FINISHED", "FAILED", "ABORTED"),
                 cap_s=300.0, what=f"statement {sql!r}")
    assert done["Status"] == "FINISHED", f"{sql!r} ended {done['Status']!r}: {done.get('Error')!r}"
    return done


def _records(data, sid):
    pages = data.get_paginator("get_statement_result").paginate(Id=sid)
    return [[next(iter(f.values())) for f in rec] for page in pages for rec in page["Records"]]


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """After ModifyCluster renames a cluster, the Data API refuses a statement naming the old
    identifier and serves the rows written before the rename under the new one.

    Reference: https://docs.aws.amazon.com/redshift/latest/mgmt/rs-mgmt-rename-cluster.html
    Reference: https://docs.aws.amazon.com/redshift-data/latest/APIReference/API_ExecuteStatement.html
    """
    rs = ctx.client("redshift")
    ec2 = ctx.client("ec2")
    data = ctx.client("redshift-data")
    net = ctx.network()
    marker = [{"Key": "sim2real", "Value": CHECK}]

    gid = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-rs-rename-"), VpcId=net.vpc_id,
        Description="sim2real rename cluster group",
        TagSpecifications=[{"ResourceType": "security-group", "Tags": marker}],
    )["GroupId"]
    ctx.on_cleanup(lambda g=gid: _delete_group(ec2, g))

    offered = {
        z["Name"]
        for page in rs.get_paginator("describe_orderable_cluster_options").paginate(NodeType=NODE)
        for opt in page["OrderableClusterOptions"]
        for z in opt.get("AvailabilityZones", [])
    }
    subnets = [net.subnets[az] for az in net.availability_zones if az in offered]
    assert subnets, f"no subnet of the network sits in a zone offering {NODE}: {sorted(offered)!r}"
    subnet_group = ctx.unique_name("sim2real-rs-rename-net-").lower()
    rs.create_cluster_subnet_group(ClusterSubnetGroupName=subnet_group, SubnetIds=subnets,
                                   Description="sim2real rename subnets", Tags=marker)
    ctx.on_cleanup(lambda n=subnet_group: _delete_subnet_group(rs, n))

    old_id = ctx.unique_name("sim2real-rs-before-").lower()
    new_id = ctx.unique_name("sim2real-rs-after-").lower()
    rs.create_cluster(
        ClusterIdentifier=old_id, ClusterType="single-node", NodeType=NODE, MasterUsername=ADMIN,
        MasterUserPassword="Rn" + secrets.token_hex(10) + "M8", DBName=DATABASE,
        PubliclyAccessible=False, ClusterSubnetGroupName=subnet_group, VpcSecurityGroupIds=[gid],
        Tags=marker,
    )
    ctx.on_cleanup(lambda a=new_id, b=old_id: _delete_either(ctx, rs, a, b))
    first = _wait(ctx, lambda: _cluster(rs, old_id),
                  lambda c: c is not None and c["ClusterStatus"] in _SETTLED,
                  cap_s=1500.0, what=f"cluster {old_id} to settle")
    assert first["ClusterStatus"] == "available", f"the cluster settled at {first['ClusterStatus']!r}"

    _statement(ctx, data, old_id, "CREATE TABLE ledger (entry INT, note VARCHAR(12))")
    _statement(ctx, data, old_id, "INSERT INTO ledger VALUES (7, 'kept'), (9, 'carried')")

    rs.modify_cluster(ClusterIdentifier=old_id, NewClusterIdentifier=new_id)
    renamed = _wait(ctx, lambda: _cluster(rs, new_id),
                    lambda c: c is not None and c["ClusterStatus"] in _SETTLED,
                    cap_s=1200.0, what=f"the cluster to settle as {new_id}")
    assert renamed["ClusterStatus"] == "available", f"the renamed cluster settled at {renamed['ClusterStatus']!r}"
    assert renamed["ClusterIdentifier"] == new_id, f"the renamed cluster reads as {renamed['ClusterIdentifier']!r}"
    _wait(ctx, lambda: _cluster(rs, old_id), lambda c: c is None, cap_s=300.0,
          what=f"the old identifier {old_id} to stop resolving")

    code, message = _refusal(lambda: data.execute_statement(
        ClusterIdentifier=old_id, Database=DATABASE, DbUser=ADMIN, Sql="SELECT entry FROM ledger"))
    assert (code, message) == ("ValidationException", "Redshift endpoint doesn't exist in this region."), (
        f"a statement naming the old identifier drew {code!r}: {message!r}"
    )

    rows = _records(data, _statement(ctx, data, new_id, "SELECT entry, note FROM ledger ORDER BY entry")["Id"])
    assert rows == [[7, "kept"], [9, "carried"]], f"the renamed cluster reads {rows!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
