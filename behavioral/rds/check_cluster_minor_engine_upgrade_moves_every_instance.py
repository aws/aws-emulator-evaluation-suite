"""cluster-minor-engine-upgrade-moves-every-instance."""

from __future__ import annotations

import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cluster-minor-engine-upgrade-moves-every-instance"
GROUP = "cluster_lifecycle"
SERVICES = ["rds"]

_ENGINE = "aurora-postgresql"
_TAGS = [{"Key": "sim2real", "Value": "cluster-engine-upgrade"}]
_CLASSES = ("db.t4g.medium", "db.t3.medium")


def _cluster(rds, ident):
    try:
        return rds.describe_db_clusters(DBClusterIdentifier=ident)["DBClusters"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBClusterNotFoundFault":
            return None
        raise


def _instance(rds, ident):
    try:
        return rds.describe_db_instances(DBInstanceIdentifier=ident)["DBInstances"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBInstanceNotFound":
            return None
        raise


def _wait_for(ctx, read, accept, what, cap_s=1500.0):
    """Poll ``read()`` until ``accept`` holds, backing off from 2 s; raise naming ``what``."""
    left = ctx.time_left()
    left = 1750.0 if left is None else left
    end = time.monotonic() + max(30.0, min(cap_s, left - 300.0))
    pause = 2.0
    while True:
        got = read()
        if got is not None and accept(got):
            return got
        if time.monotonic() > end:
            raise AssertionError(f"never reached {what}; last read {got!r}")
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _upgrade_pair(rds):
    """An (older, newer) minor-version pair of one major, the newer a valid in-place target."""
    versions, marker = [], None
    while True:
        page = rds.describe_db_engine_versions(
            Engine=_ENGINE, **({"Marker": marker} if marker else {})
        )
        versions.extend(page["DBEngineVersions"])
        marker = page.get("Marker")
        if not marker:
            break
    default = rds.describe_db_engine_versions(Engine=_ENGINE, DefaultOnly=True)["DBEngineVersions"]
    assert default, f"no default {_ENGINE} engine version in this region"
    newest = default[0]["EngineVersion"]
    family = default[0]["DBParameterGroupFamily"]
    older = [
        v["EngineVersion"] for v in versions
        if v["DBParameterGroupFamily"] == family and v["EngineVersion"] != newest
        and any(t["EngineVersion"] == newest and not t["IsMajorVersionUpgrade"]
                for t in v.get("ValidUpgradeTarget", []))
    ]
    assert older, f"no {family} version lists {newest} as a minor upgrade target"
    # The closest older version: the shortest upgrade.
    older.sort(key=lambda s: [int(p) if p.isdigit() else 0 for p in s.split(".")])
    return older[-1], newest


def _gone(read, what):
    end = time.monotonic() + 1500
    pause = 2.0
    while read() is not None:
        if time.monotonic() > end:
            raise RuntimeError(f"{what} still present after its delete")
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _drop_instance(rds, ident):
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
            got = _instance(rds, ident)
            if got is not None and got["DBInstanceStatus"] == "deleting":
                break
        time.sleep(pause)
        pause = min(pause * 2, 120.0)
    _gone(lambda: _instance(rds, ident), f"instance {ident}")


def _drop_cluster(rds, ident):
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


def _drop_when_free(call, busy, gone):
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
    """ModifyDBCluster with a newer minor EngineVersion upgrades the whole Aurora cluster: once
    it is available, the cluster and the instance in it both report the new version.
    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_ModifyDBCluster.html
    """
    rds = ctx.client("rds")
    ec2 = ctx.client("ec2")
    net = ctx.network()
    older, newer = _upgrade_pair(rds)
    orderable = {
        o["DBInstanceClass"]
        for cls in _CLASSES
        for o in rds.describe_orderable_db_instance_options(
            Engine=_ENGINE, EngineVersion=older, DBInstanceClass=cls
        )["OrderableDBInstanceOptions"]
    }
    usable = [c for c in _CLASSES if c in orderable]
    assert usable, f"none of {_CLASSES!r} is orderable for {_ENGINE} {older}"

    # The cluster's own group, with no ingress: nothing connects to it.
    sg = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-clupg-sg-"),
        Description="sim2real cluster engine upgrade",
        VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _TAGS}],
    )["GroupId"]
    ctx.on_cleanup(lambda g=sg: _drop_when_free(
        lambda: ec2.delete_security_group(GroupId=g), ("DependencyViolation",),
        ("InvalidGroup.NotFound",),
    ))

    subnets = ctx.unique_name("sim2real-clupg-sn-")
    rds.create_db_subnet_group(
        DBSubnetGroupName=subnets, DBSubnetGroupDescription="sim2real cluster engine upgrade",
        SubnetIds=net.subnet_ids, Tags=_TAGS,
    )
    ctx.on_cleanup(lambda n=subnets: _drop_when_free(
        lambda: rds.delete_db_subnet_group(DBSubnetGroupName=n),
        ("InvalidDBSubnetGroupStateFault",), ("DBSubnetGroupNotFoundFault",),
    ))

    cluster = ctx.unique_name("sim2real-clupg-cl-")
    rds.create_db_cluster(
        DBClusterIdentifier=cluster, Engine=_ENGINE, EngineVersion=older,
        MasterUsername="upgradeowner", MasterUserPassword="Pw" + secrets.token_hex(16),
        DBSubnetGroupName=subnets, VpcSecurityGroupIds=[sg], BackupRetentionPeriod=1,
        DeletionProtection=False, AutoMinorVersionUpgrade=False, Tags=_TAGS,
    )
    ctx.on_cleanup(lambda c=cluster: _drop_cluster(rds, c))

    member = ctx.unique_name("sim2real-clupg-db-")
    rds.create_db_instance(
        DBInstanceIdentifier=member, DBClusterIdentifier=cluster, Engine=_ENGINE,
        DBInstanceClass=usable[0], PubliclyAccessible=False, AutoMinorVersionUpgrade=False,
        Tags=_TAGS,
    )
    ctx.on_cleanup(lambda i=member: _drop_instance(rds, i))
    first = _wait_for(ctx, lambda: _instance(rds, member),
                      lambda d: d["DBInstanceStatus"] == "available", "the instance available")
    assert first["EngineVersion"] == older, (
        f"the instance should start at {older}: {first['EngineVersion']!r}"
    )
    _wait_for(ctx, lambda: _cluster(rds, cluster), lambda c: c["Status"] == "available",
              "the cluster available")

    resp = rds.modify_db_cluster(
        DBClusterIdentifier=cluster, EngineVersion=newer, ApplyImmediately=True
    )["DBCluster"]
    assert resp["DBClusterIdentifier"] == cluster, resp["DBClusterIdentifier"]

    done = _wait_for(
        ctx, lambda: _cluster(rds, cluster),
        lambda c: c["Status"] == "available" and c["EngineVersion"] == newer,
        f"the cluster available at {newer}",
    )
    assert [m["DBInstanceIdentifier"] for m in done["DBClusterMembers"]] == [member], (
        f"the cluster's members after the upgrade: {done['DBClusterMembers']!r}"
    )
    moved = _wait_for(
        ctx, lambda: _instance(rds, member),
        lambda d: d["DBInstanceStatus"] == "available" and d["EngineVersion"] == newer,
        f"the instance available at {newer}", cap_s=900.0,
    )
    assert moved["DBClusterIdentifier"] == cluster, moved["DBClusterIdentifier"]
    assert "EngineVersion" not in moved.get("PendingModifiedValues", {}), (
        f"no version change should stay pending: {moved.get('PendingModifiedValues')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
