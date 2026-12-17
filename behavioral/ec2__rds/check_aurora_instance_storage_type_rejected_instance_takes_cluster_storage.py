"""aurora-instance-storage-type-rejected-instance-takes-cluster-storage."""
from __future__ import annotations

import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "aurora-instance-storage-type-rejected-instance-takes-cluster-storage"
GROUP = "storage"
SERVICES = ["ec2", "rds"]

_TAG = {"Key": "sim2real", "Value": CHECK}
_ENGINE = "aurora-postgresql"
_CLASS = "db.serverless"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, unless the code means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until(read, done, *, what: str, budget_s: float):
    """Read until ``done(value)``; back off from 1 s to 20 s and raise when the budget runs out."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises naming what came back."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call succeeded: {got!r}")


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


def _rds_interfaces(ec2, vpc_id, sg_id):
    """Network interfaces in the VPC that carry the check's security group."""
    pages = ec2.get_paginator("describe_network_interfaces").paginate(
        Filters=[{"Name": "vpc-id", "Values": [vpc_id]}, {"Name": "group-id", "Values": [sg_id]}]
    )
    return [n for p in pages for n in p["NetworkInterfaces"]]


def _delete_sg(ec2, vpc_id, sg_id):
    """Delete the group once no interface in the VPC still holds it."""
    _until(lambda: _rds_interfaces(ec2, vpc_id, sg_id), lambda v: v == [],
           what="security group released by every interface", budget_s=900)
    ec2.delete_security_group(GroupId=sg_id)


def _network(ctx, ec2, rds):
    """A VPC with one subnet per Aurora-capable zone (at most three) and one security group."""
    offered = set()
    pages = rds.get_paginator("describe_orderable_db_instance_options").paginate(
        Engine=_ENGINE, DBInstanceClass=_CLASS
    )
    for page in pages:
        for opt in page["OrderableDBInstanceOptions"]:
            offered |= {z["Name"] for z in opt["AvailabilityZones"]}
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in offered
    )
    assert len(zones) >= 2, f"need two zones offering {_CLASS}; usable zones were {zones!r}"
    spec = [{"ResourceType": "vpc", "Tags": [_TAG]}]
    vpc_id = ec2.create_vpc(CidrBlock="10.61.0.0/16", TagSpecifications=spec)["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    subnets = []
    for i, zone in enumerate(zones[:3]):
        sid = ec2.create_subnet(
            VpcId=vpc_id, CidrBlock=f"10.61.{i}.0/24", AvailabilityZone=zone,
            TagSpecifications=[{"ResourceType": "subnet", "Tags": [_TAG]}],
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(_teardown(lambda s=sid: ec2.delete_subnet(SubnetId=s),
                                 "InvalidSubnetID.NotFound"))
        subnets.append(sid)
    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-xsvc-sg-"), Description="sim2real aurora storage",
        VpcId=vpc_id, TagSpecifications=[{"ResourceType": "security-group", "Tags": [_TAG]}],
    )["GroupId"]
    ctx.on_cleanup(_teardown(lambda: _delete_sg(ec2, vpc_id, sg_id), "InvalidGroup.NotFound"))
    return vpc_id, subnets, sg_id


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """CreateDBInstance in an I/O-Optimized Aurora cluster refuses a StorageType of its own and
    creates nothing; the same call without one succeeds and reports the cluster's storage type.

    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_CreateDBInstance.html
    """
    ec2 = ctx.client("ec2")
    rds = ctx.client("rds")
    vpc_id, subnets, sg_id = _network(ctx, ec2, rds)

    group = ctx.unique_name("sim2real-xsvc-sng-")
    rds.create_db_subnet_group(
        DBSubnetGroupName=group, DBSubnetGroupDescription="sim2real aurora storage",
        SubnetIds=subnets, Tags=[_TAG],
    )
    ctx.on_cleanup(_teardown(lambda: rds.delete_db_subnet_group(DBSubnetGroupName=group),
                             "DBSubnetGroupNotFoundFault"))

    cid = ctx.unique_name("sim2real-xsvc-ioc-")

    def _drop_cluster():
        rds.delete_db_cluster(DBClusterIdentifier=cid, SkipFinalSnapshot=True)
        _until(lambda: _cluster(rds, cid), lambda c: c is None, what="cluster deleted",
               budget_s=900)

    rds.create_db_cluster(
        DBClusterIdentifier=cid, Engine=_ENGINE, StorageType="aurora-iopt1",
        MasterUsername="sim2real", MasterUserPassword="S2r" + secrets.token_hex(12),
        DBSubnetGroupName=group, VpcSecurityGroupIds=[sg_id],
        ServerlessV2ScalingConfiguration={"MinCapacity": 0.5, "MaxCapacity": 1.0},
        BackupRetentionPeriod=1, Tags=[_TAG],
    )
    ctx.on_cleanup(_teardown(_drop_cluster, "DBClusterNotFoundFault"))
    cluster = _until(lambda: _cluster(rds, cid), lambda c: c and c["Status"] == "available",
                     what="cluster available", budget_s=900)
    assert cluster.get("StorageType") == "aurora-iopt1", (
        f"cluster StorageType is {cluster.get('StorageType')!r}, expected 'aurora-iopt1'"
    )

    bad = ctx.unique_name("sim2real-xsvc-iob-")

    def _create_bad():
        made = rds.create_db_instance(
            DBInstanceIdentifier=bad, DBClusterIdentifier=cid, Engine=_ENGINE,
            DBInstanceClass=_CLASS, StorageType="aurora-iopt1", Tags=[_TAG],
        )
        ctx.on_cleanup(_teardown(
            lambda: rds.delete_db_instance(DBInstanceIdentifier=bad, SkipFinalSnapshot=True),
            "DBInstanceNotFound"))
        return made["DBInstance"]["DBInstanceStatus"]

    got = _refusal(_create_bad)
    assert got == ("InvalidParameterCombination", "You can't specify the storage type for a DB instance in an Aurora DB cluster."), (
        f"instance StorageType inside an Aurora cluster answered {got!r}"
    )
    assert _instance(rds, bad) is None, "the refused instance exists after the refusal"
    assert _rds_interfaces(ec2, vpc_id, sg_id) == [], (
        "a network interface with the check's group appeared after the refused create"
    )

    good = ctx.unique_name("sim2real-xsvc-iog-")

    def _drop_instance():
        rds.delete_db_instance(DBInstanceIdentifier=good, SkipFinalSnapshot=True)
        _until(lambda: _instance(rds, good), lambda i: i is None, what="instance deleted",
               budget_s=1200)

    rds.create_db_instance(
        DBInstanceIdentifier=good, DBClusterIdentifier=cid, Engine=_ENGINE,
        DBInstanceClass=_CLASS, Tags=[_TAG],
    )
    ctx.on_cleanup(_teardown(_drop_instance, "DBInstanceNotFound"))
    inst = _until(lambda: _instance(rds, good), lambda i: i and i["DBInstanceStatus"] == "available",
                  what="instance available", budget_s=1500)
    assert inst.get("StorageType") == "aurora-iopt1", (
        f"instance StorageType is {inst.get('StorageType')!r}, expected the cluster's 'aurora-iopt1'"
    )
    assert inst["DBSubnetGroup"]["VpcId"] == vpc_id, "instance subnet group is not in the check's VPC"
    enis = _until(lambda: _rds_interfaces(ec2, vpc_id, sg_id), lambda v: len(v) >= 1,
                  what="an interface carrying the check's group", budget_s=300)
    stray = [n["SubnetId"] for n in enis if n["SubnetId"] not in subnets]
    assert stray == [], f"interfaces sit outside the check's subnets: {stray!r}"
    assert inst["AvailabilityZone"] in {n["AvailabilityZone"] for n in enis}, (
        f"instance zone {inst['AvailabilityZone']!r} has no interface of the check's group"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
