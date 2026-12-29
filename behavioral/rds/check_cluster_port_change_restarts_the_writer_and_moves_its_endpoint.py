"""cluster-port-change-restarts-the-writer-and-moves-its-endpoint."""

from __future__ import annotations

import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cluster-port-change-restarts-the-writer-and-moves-its-endpoint"
GROUP = "cluster_lifecycle"
SERVICES = ["rds"]

_OLD_PORT = 5432
_NEW_PORT = 6432
_TAGS = [{"Key": "sim2real", "Value": "cluster-port-change"}]
_CLASSES = ("db.t4g.medium", "db.t3.medium")
_RESTARTED = "DB instance restarted"


def _cluster(rds, ident):
    try:
        return rds.describe_db_clusters(DBClusterIdentifier=ident)["DBClusters"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBClusterNotFoundFault":
            return None
        raise


def _member(rds, ident):
    try:
        return rds.describe_db_instances(DBInstanceIdentifier=ident)["DBInstances"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBInstanceNotFound":
            return None
        raise


def _await(ctx, read, accept, what, cap_s=1500.0):
    """Poll ``read()`` until ``accept`` holds, backing off from 2 s; raise naming ``what``."""
    left = ctx.time_left()
    left = 1700.0 if left is None else left
    end = time.monotonic() + max(30.0, min(cap_s, left - 300.0))
    pause = 2.0
    while True:
        got = read()
        if got is not None and accept(got):
            return got
        if time.monotonic() > end:
            raise AssertionError(f"never reached {what}; last read {got!r}")
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _instance_events(rds, ident):
    """The instance's events over the last two hours, oldest first."""
    found, marker = [], None
    while True:
        page = rds.describe_events(
            SourceIdentifier=ident, SourceType="db-instance", Duration=120,
            **({"Marker": marker} if marker else {}),
        )
        found.extend(page["Events"])
        marker = page.get("Marker")
        if not marker:
            return sorted(found, key=lambda e: e["Date"])


def _gone(read, what):
    end = time.monotonic() + 1500
    pause = 2.0
    while read() is not None:
        if time.monotonic() > end:
            raise RuntimeError(f"{what} still present after its delete")
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _remove_instance(rds, ident):
    pause = 2.0
    for _ in range(10):
        try:
            rds.delete_db_instance(DBInstanceIdentifier=ident, SkipFinalSnapshot=True)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "DBInstanceNotFound":
                return
            if code != "InvalidDBInstanceState":
                raise
            got = _member(rds, ident)
            if got is not None and got["DBInstanceStatus"] == "deleting":
                break
        time.sleep(pause)
        pause = min(pause * 2, 120.0)
    _gone(lambda: _member(rds, ident), f"instance {ident}")


def _remove_cluster(rds, ident):
    pause = 2.0
    for _ in range(10):
        try:
            rds.delete_db_cluster(DBClusterIdentifier=ident, SkipFinalSnapshot=True)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "DBClusterNotFoundFault":
                return
            if code != "InvalidDBClusterStateFault":
                raise
            got = _cluster(rds, ident)
            if got is not None and got["Status"] == "deleting":
                break
        time.sleep(pause)
        pause = min(pause * 2, 120.0)
    _gone(lambda: _cluster(rds, ident), f"cluster {ident}")


def _backoff_delete(call, busy, gone):
    pause = 2.0
    for _ in range(10):
        try:
            call()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code in gone:
                return
            if code not in busy:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 120.0)
    call()


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ModifyDBCluster with a new Port restarts the cluster's writer: it lists a restart event
    after the change, and the cluster's Port and the writer's endpoint port read the new port.
    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_ModifyDBCluster.html
    """
    rds = ctx.client("rds")
    ec2 = ctx.client("ec2")
    net = ctx.network()

    versions = rds.describe_db_engine_versions(
        Engine="aurora-postgresql", DefaultOnly=True
    )["DBEngineVersions"]
    assert versions, "no default aurora-postgresql engine version in this region"
    version = versions[0]["EngineVersion"]
    orderable = {
        o["DBInstanceClass"]
        for cls in _CLASSES
        for o in rds.describe_orderable_db_instance_options(
            Engine="aurora-postgresql", EngineVersion=version, DBInstanceClass=cls
        )["OrderableDBInstanceOptions"]
    }
    usable = [c for c in _CLASSES if c in orderable]
    assert usable, f"none of {_CLASSES!r} is orderable for aurora-postgresql {version}"

    # The cluster's own group, with no ingress: nothing connects to it.
    sg = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-clport-sg-"),
        Description="sim2real cluster port change",
        VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _TAGS}],
    )["GroupId"]
    ctx.on_cleanup(lambda g=sg: _backoff_delete(
        lambda: ec2.delete_security_group(GroupId=g), ("DependencyViolation",),
        ("InvalidGroup.NotFound",),
    ))

    subnets = ctx.unique_name("sim2real-clport-sn-")
    rds.create_db_subnet_group(
        DBSubnetGroupName=subnets, DBSubnetGroupDescription="sim2real cluster port change",
        SubnetIds=net.subnet_ids, Tags=_TAGS,
    )
    ctx.on_cleanup(lambda n=subnets: _backoff_delete(
        lambda: rds.delete_db_subnet_group(DBSubnetGroupName=n),
        ("InvalidDBSubnetGroupStateFault",), ("DBSubnetGroupNotFoundFault",),
    ))

    cluster = ctx.unique_name("sim2real-clport-cl-")
    rds.create_db_cluster(
        DBClusterIdentifier=cluster, Engine="aurora-postgresql", EngineVersion=version,
        MasterUsername="portowner", MasterUserPassword="Pw" + secrets.token_hex(16),
        Port=_OLD_PORT, DBSubnetGroupName=subnets, VpcSecurityGroupIds=[sg],
        BackupRetentionPeriod=1, DeletionProtection=False, Tags=_TAGS,
    )
    ctx.on_cleanup(lambda c=cluster: _remove_cluster(rds, c))

    writer = ctx.unique_name("sim2real-clport-db-")
    rds.create_db_instance(
        DBInstanceIdentifier=writer, DBClusterIdentifier=cluster, Engine="aurora-postgresql",
        DBInstanceClass=usable[0], PubliclyAccessible=False, Tags=_TAGS,
    )
    ctx.on_cleanup(lambda i=writer: _remove_instance(rds, i))
    up = _await(ctx, lambda: _member(rds, writer), lambda d: d["DBInstanceStatus"] == "available",
                "the writer available")
    assert up["Endpoint"]["Port"] == _OLD_PORT, f"writer port before the change: {up['Endpoint']!r}"
    desc = _await(ctx, lambda: _cluster(rds, cluster), lambda c: c["Status"] == "available",
                  "the cluster available")
    assert desc["Port"] == _OLD_PORT, f"the cluster should listen on {_OLD_PORT}: {desc['Port']!r}"
    seen = _instance_events(rds, writer)
    assert seen, "RDS listed no event for the writer it just created"
    before_change = seen[-1]["Date"]

    rds.modify_db_cluster(DBClusterIdentifier=cluster, Port=_NEW_PORT, ApplyImmediately=True)
    moved = _await(
        ctx, lambda: _cluster(rds, cluster),
        lambda c: c["Status"] == "available" and c["Port"] == _NEW_PORT,
        f"the cluster available on port {_NEW_PORT}", cap_s=1200.0,
    )
    assert [m["DBInstanceIdentifier"] for m in moved["DBClusterMembers"]] == [writer], (
        f"the cluster's members: {moved['DBClusterMembers']!r}"
    )
    inst = _await(
        ctx, lambda: _member(rds, writer),
        lambda d: d["DBInstanceStatus"] == "available" and d["Endpoint"]["Port"] == _NEW_PORT,
        f"the writer available on port {_NEW_PORT}", cap_s=1200.0,
    )
    assert inst["DBClusterIdentifier"] == cluster, inst["DBClusterIdentifier"]
    _await(
        ctx, lambda: _instance_events(rds, writer),
        lambda evs: any(e["Message"] == _RESTARTED and e["Date"] > before_change for e in evs),
        "a restart event for the writer after the port change", cap_s=600.0,
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
