"""point-in-time-restore-yields-cluster-without-member-instances."""

from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "point-in-time-restore-yields-cluster-without-member-instances"
GROUP = "cluster_restore"
SERVICES = ["rds"]

_ENGINE = "aurora-postgresql"
_TAGS = [{"Key": "sim2real", "Value": "pitr-cluster-only"}]


def _left(ctx, cap):
    """A poll budget no larger than cap and never past the check's remaining time."""
    left = ctx.time_left()
    return cap if left is None else max(30.0, min(cap, left - 120.0))


def _wait_for(read, done, *, budget_s, what):
    """Call read() until done(value) holds; raise naming what on timeout."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"timed out after {budget_s:.0f}s waiting for {what}; last {value!r}")
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _cluster(rds, cid):
    try:
        return rds.describe_db_clusters(DBClusterIdentifier=cid)["DBClusters"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBClusterNotFoundFault":
            return None
        raise


def _instance(rds, iid):
    try:
        return rds.describe_db_instances(DBInstanceIdentifier=iid)["DBInstances"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBInstanceNotFound":
            return None
        raise


def _drop_instance(rds, iid):
    """Delete one instance and wait until it no longer describes."""
    wait_s = 2.0
    for _ in range(10):
        try:
            rds.delete_db_instance(DBInstanceIdentifier=iid, SkipFinalSnapshot=True)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "DBInstanceNotFound":
                return
            if code != "InvalidDBInstanceState":
                raise
            time.sleep(wait_s)
            wait_s = min(wait_s * 2, 60.0)
    _wait_for(lambda: _instance(rds, iid), lambda i: i is None, budget_s=1500, what=f"{iid} gone")


def _drop_cluster(rds, cid):
    """Delete one cluster without a final snapshot or retained backups and wait until it is gone."""
    wait_s = 2.0
    for _ in range(10):
        try:
            rds.delete_db_cluster(
                DBClusterIdentifier=cid, SkipFinalSnapshot=True, DeleteAutomatedBackups=True
            )
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "DBClusterNotFoundFault":
                return
            if code != "InvalidDBClusterStateFault":
                raise
            time.sleep(wait_s)
            wait_s = min(wait_s * 2, 60.0)
    _wait_for(lambda: _cluster(rds, cid), lambda c: c is None, budget_s=1500, what=f"{cid} gone")


def _retrying(delete, busy, gone):
    """Run delete() with backoff while a dependent still holds the resource."""
    pause = 2.0
    for attempt in range(10):
        try:
            delete()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code in gone:
                return
            if code not in busy or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 60.0)


def _placement(ctx, rds):
    """A closed security group and a DB subnet group of the run's network for the clusters."""
    ec2 = ctx.client("ec2")
    net = ctx.network()
    sg = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-pitr-sg-"),
        Description="sim2real aurora restore, no ingress",
        VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _TAGS}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _retrying(
        lambda: ec2.delete_security_group(GroupId=sg), ("DependencyViolation",), ("InvalidGroup.NotFound",)
    ))
    group = ctx.unique_name("sim2real-pitr-sng-").lower()
    rds.create_db_subnet_group(
        DBSubnetGroupName=group,
        DBSubnetGroupDescription="sim2real aurora restore",
        SubnetIds=net.subnet_ids,
        Tags=_TAGS,
    )
    ctx.on_cleanup(lambda: _retrying(
        lambda: rds.delete_db_subnet_group(DBSubnetGroupName=group),
        ("InvalidDBSubnetGroupStateFault",), ("DBSubnetGroupNotFoundFault",),
    ))
    return sg, group


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Restoring an Aurora cluster with one writer to a point in time yields an available cluster with
    no member instances; the source keeps its writer.
    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/AuroraUserGuide/aurora-pitr.html
    """
    rds = ctx.client("rds")
    sg, group = _placement(ctx, rds)
    versions = rds.describe_db_engine_versions(Engine=_ENGINE, DefaultOnly=True)["DBEngineVersions"]
    assert versions, f"no default {_ENGINE} version is offered in {ctx.region}"
    version = versions[0]["EngineVersion"]

    source = ctx.unique_name("sim2real-pitr-src-").lower()
    rds.create_db_cluster(
        DBClusterIdentifier=source,
        Engine=_ENGINE,
        EngineVersion=version,
        MasterUsername="pitradmin",
        ManageMasterUserPassword=False,
        MasterUserPassword="Sim2RealPitr-" + ctx.unique_name("p")[-10:],
        DBSubnetGroupName=group,
        VpcSecurityGroupIds=[sg],
        BackupRetentionPeriod=1,
        DeletionProtection=False,
        ServerlessV2ScalingConfiguration={"MinCapacity": 0.5, "MaxCapacity": 1.0},
        Tags=_TAGS,
    )
    ctx.on_cleanup(lambda: _drop_cluster(rds, source))
    writer = ctx.unique_name("sim2real-pitr-w-").lower()
    rds.create_db_instance(
        DBInstanceIdentifier=writer,
        DBClusterIdentifier=source,
        Engine=_ENGINE,
        DBInstanceClass="db.serverless",
        PubliclyAccessible=False,
        Tags=_TAGS,
    )
    ctx.on_cleanup(lambda: _drop_instance(rds, writer))

    _wait_for(lambda: _instance(rds, writer), lambda i: i and i["DBInstanceStatus"] == "available",
              budget_s=_left(ctx, 1200), what=f"writer {writer} available")
    src = _wait_for(lambda: _cluster(rds, source),
                    lambda c: c and c["Status"] == "available" and c.get("LatestRestorableTime"),
                    budget_s=_left(ctx, 900), what=f"source {source} restorable")
    members = [(m["DBInstanceIdentifier"], m["IsClusterWriter"]) for m in src["DBClusterMembers"]]
    assert members == [(writer, True)], f"source members are {members!r}, expected its one writer"

    target = ctx.unique_name("sim2real-pitr-dst-").lower()
    restored = rds.restore_db_cluster_to_point_in_time(
        DBClusterIdentifier=target,
        SourceDBClusterIdentifier=source,
        UseLatestRestorableTime=True,
        DBSubnetGroupName=group,
        VpcSecurityGroupIds=[sg],
        Tags=_TAGS,
    )["DBCluster"]
    ctx.on_cleanup(lambda: _drop_cluster(rds, target))
    arn = restored["DBClusterArn"]
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:rds:{re.escape(ctx.region)}:{ctx.account}:cluster:{re.escape(target)}", arn
    ), f"the restored cluster's ARN {arn!r} does not name {target!r}"

    done = _wait_for(lambda: _cluster(rds, target), lambda c: c and c["Status"] == "available",
                     budget_s=_left(ctx, 1500), what=f"restored {target} available")
    assert done["DBClusterMembers"] == [], (
        f"a point-in-time restore must create no instances, got members {done['DBClusterMembers']!r}"
    )
    assert (done["Engine"], done["EngineVersion"]) == (_ENGINE, version), (
        f"restored engine {done['Engine']!r} {done['EngineVersion']!r}, expected {_ENGINE!r} {version!r}"
    )
    listed = rds.describe_db_instances(
        Filters=[{"Name": "db-cluster-id", "Values": [arn]}]
    )["DBInstances"]
    assert [i["DBInstanceIdentifier"] for i in listed] == [], (
        f"instances listed in the restored cluster: {[i['DBInstanceIdentifier'] for i in listed]!r}"
    )
    after = _cluster(rds, source)
    kept = [(m["DBInstanceIdentifier"], m["IsClusterWriter"]) for m in after["DBClusterMembers"]]
    assert kept == [(writer, True)], f"after the restore the source members are {kept!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
