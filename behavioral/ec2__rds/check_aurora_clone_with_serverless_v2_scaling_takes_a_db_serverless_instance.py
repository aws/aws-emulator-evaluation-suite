"""aurora-clone-with-serverless-v2-scaling-takes-a-db-serverless-instance."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "aurora-clone-with-serverless-v2-scaling-takes-a-db-serverless-instance"
GROUP = "cloning"
SERVICES = ["ec2", "rds"]

_CIDR = "10.73.0.0/16"
_SUBNETS = ("10.73.1.0/24", "10.73.2.0/24")
_SCALING = {"MinCapacity": 0.5, "MaxCapacity": 1.0}
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _remaining(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(30.0, min(cap_s, left - 120.0))


def _until(read, done, what: str, budget_s: float):
    """Repeat ``read`` with a backoff starting at 2 s until ``done``; raise quoting the last."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out after {budget_s:.0f}s waiting for {what}: {value!r}")
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _net_delete(fn, missing: str) -> None:
    """One network delete, re-sent while RDS still holds ENIs there; at most 10 attempts."""
    pause = 2.0
    for attempt in range(10):
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == missing:
                return
            if code != "DependencyViolation" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 60.0)


def _labels(kind: str, name: str) -> list:
    return [{"ResourceType": kind,
             "Tags": [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": CHECK}]}]


def _network(ctx, ec2, name: str):
    listed = ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}]
    )["AvailabilityZones"]
    zones = sorted(z["ZoneName"] for z in listed)
    assert len(zones) >= 2, f"only {len(zones)} zone(s) available for the subnet group"
    vpc = ec2.create_vpc(CidrBlock=_CIDR, TagSpecifications=_labels("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda v=vpc: _net_delete(lambda: ec2.delete_vpc(VpcId=v),
                                             "InvalidVpcID.NotFound"))
    subnets = []
    for zone, cidr in zip(zones[:2], _SUBNETS):
        sub = ec2.create_subnet(VpcId=vpc, CidrBlock=cidr, AvailabilityZone=zone,
                                TagSpecifications=_labels("subnet", name))["Subnet"]["SubnetId"]
        ctx.on_cleanup(lambda s=sub: _net_delete(lambda: ec2.delete_subnet(SubnetId=s),
                                                 "InvalidSubnetID.NotFound"))
        subnets.append(sub)
    sg = ec2.create_security_group(
        GroupName=name, Description="sim2real clone group without ingress", VpcId=vpc,
        TagSpecifications=_labels("security-group", name),
    )["GroupId"]
    ctx.on_cleanup(lambda g=sg: _net_delete(lambda: ec2.delete_security_group(GroupId=g),
                                            "InvalidGroup.NotFound"))
    return vpc, subnets, sg


def _cluster(rds, ident: str) -> dict:
    return rds.describe_db_clusters(DBClusterIdentifier=ident)["DBClusters"][0]


def _wait_absent(read, missing: str, what: str) -> None:
    def probe():
        try:
            return read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == missing:
                return None
            raise

    _until(probe, lambda s: s is None, what, 1500.0)


def _remove_instance(rds, ident: str) -> None:
    try:
        rds.delete_db_instance(DBInstanceIdentifier=ident, SkipFinalSnapshot=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DBInstanceNotFound":
            raise
    _wait_absent(lambda: rds.describe_db_instances(DBInstanceIdentifier=ident)["DBInstances"][0][
        "DBInstanceStatus"], "DBInstanceNotFound", f"instance {ident} to be deleted")


def _remove_cluster(rds, ident: str) -> None:
    try:
        rds.delete_db_cluster(DBClusterIdentifier=ident, SkipFinalSnapshot=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DBClusterNotFoundFault":
            raise
    _wait_absent(lambda: _cluster(rds, ident)["Status"], "DBClusterNotFoundFault",
                 f"cluster {ident} to be deleted")


def _serverless_instance(rds, ident: str, cluster: str) -> dict:
    return rds.create_db_instance(
        DBInstanceIdentifier=ident, DBClusterIdentifier=cluster, Engine="aurora-postgresql",
        DBInstanceClass="db.serverless", PubliclyAccessible=False,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A copy-on-write clone given a Serverless v2 scaling configuration reports that
    configuration and takes a db.serverless instance, though its provisioned source had none.

    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/AuroraUserGuide/Aurora.Managing.Clone.html
    """
    ec2 = ctx.client("ec2")
    rds = ctx.client("rds")
    source = ctx.unique_name("sim2real-xsvc-src-")
    clone = f"{source}-c"
    vpc, subnets, sg = _network(ctx, ec2, source)

    rds.create_db_subnet_group(
        DBSubnetGroupName=source, DBSubnetGroupDescription="sim2real clone subnets",
        SubnetIds=subnets, Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _net_delete(
        lambda: rds.delete_db_subnet_group(DBSubnetGroupName=source), "DBSubnetGroupNotFoundFault"))

    rds.create_db_cluster(
        DBClusterIdentifier=source, Engine="aurora-postgresql", MasterUsername="dbadmin",
        MasterUserPassword=f"P{uuid.uuid4().hex}", DBSubnetGroupName=source,
        VpcSecurityGroupIds=[sg], BackupRetentionPeriod=1, DeletionProtection=False,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _remove_cluster(rds, source))
    src = _until(lambda: _cluster(rds, source), lambda c: c["Status"] == "available",
                 "the source cluster to be available", _remaining(ctx, 900.0))
    assert "ServerlessV2ScalingConfiguration" not in src, (
        f"the source cluster carries a scaling configuration: {src.get('ServerlessV2ScalingConfiguration')!r}"
    )
    assert src.get("CloneGroupId") is None, (
        f"a cluster never cloned reads clone group {src.get('CloneGroupId')!r}"
    )

    # A clone needs a source with at least one healthy instance.
    primary = f"{source}-p"
    rds.create_db_instance(
        DBInstanceIdentifier=primary, DBClusterIdentifier=source, Engine="aurora-postgresql",
        DBInstanceClass="db.t4g.medium", PubliclyAccessible=False,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _remove_instance(rds, primary))
    _until(lambda: rds.describe_db_instances(DBInstanceIdentifier=primary)["DBInstances"][0],
           lambda i: i["DBInstanceStatus"] == "available", "the source's instance to be available",
           _remaining(ctx, 1200.0))

    rds.restore_db_cluster_to_point_in_time(
        DBClusterIdentifier=clone, SourceDBClusterIdentifier=source, RestoreType="copy-on-write",
        UseLatestRestorableTime=True, DBSubnetGroupName=source, VpcSecurityGroupIds=[sg],
        ServerlessV2ScalingConfiguration=_SCALING, Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _remove_cluster(rds, clone))
    cloned = _until(lambda: _cluster(rds, clone), lambda c: c["Status"] == "available",
                    "the clone to be available", _remaining(ctx, 900.0))
    got = cloned.get("ServerlessV2ScalingConfiguration", {})
    assert (got.get("MinCapacity"), got.get("MaxCapacity")) == (0.5, 1.0), (
        f"the clone's scaling configuration reads {got!r}, expected 0.5 to 1.0 ACUs"
    )
    group = cloned.get("CloneGroupId")
    assert isinstance(group, str) and _UUID.fullmatch(group), (
        f"the clone's clone group id is {group!r}, not a UUID"
    )
    assert cloned.get("CrossAccountClone") is False, (
        f"a clone of this account's own cluster reads CrossAccountClone "
        f"{cloned.get('CrossAccountClone')!r}"
    )
    # The source had no clone group before; cloning puts it in the clone's group.
    linked = _cluster(rds, source).get("CloneGroupId")
    assert linked == group, (
        f"after cloning the source reads clone group {linked!r}, not the clone's"
    )

    member = f"{source}-s"
    _serverless_instance(rds, member, clone)
    ctx.on_cleanup(lambda: _remove_instance(rds, member))
    ready = _until(lambda: rds.describe_db_instances(DBInstanceIdentifier=member)["DBInstances"][0],
                   lambda i: i["DBInstanceStatus"] == "available",
                   "the db.serverless instance to be available", _remaining(ctx, 1200.0))
    assert ready["DBInstanceClass"] == "db.serverless", (
        f"the clone's instance class is {ready['DBInstanceClass']!r}"
    )
    assert ready["DBClusterIdentifier"] == clone, (
        f"the instance joined {ready['DBClusterIdentifier']!r}, not the clone"
    )
    assert ready["DBSubnetGroup"]["VpcId"] == vpc, "the clone's instance is outside the check's VPC"
    members = [m["DBInstanceIdentifier"] for m in _cluster(rds, clone)["DBClusterMembers"]]
    assert members == [member], f"the clone lists members {members!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
