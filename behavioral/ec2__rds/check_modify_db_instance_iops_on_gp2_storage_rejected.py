"""modify-db-instance-iops-on-gp2-storage-rejected."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "modify-db-instance-iops-on-gp2-storage-rejected"
GROUP = "storage"
SERVICES = ["ec2", "rds"]

_CIDR = "10.71.0.0/16"
_SUBNETS = ("10.71.1.0/24", "10.71.2.0/24")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(30.0, min(cap_s, left - 120.0))


def _wait_for(read, done, what: str, budget_s: float):
    """Poll ``read`` with backoff until ``done(value)``; raise naming the last value otherwise."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _retry_dependency(fn, gone: str) -> None:
    """Run a network delete, waiting out ENIs that RDS still releases; bounded at 10 attempts."""
    pause = 2.0
    for attempt in range(10):
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == gone:
                return
            if code != "DependencyViolation" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 60.0)


def _tag_spec(kind: str, name: str) -> list:
    return [{"ResourceType": kind, "Tags": [{"Key": "Name", "Value": name},
                                            {"Key": "sim2real", "Value": CHECK}]}]


def _own_network(ctx, ec2, name: str):
    """A VPC with one subnet in each of two zones and a security group without ingress."""
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]},
                     {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
    )
    assert len(zones) >= 2, f"the region offers {len(zones)} availability zone(s), RDS needs two"
    vpc_id = ec2.create_vpc(CidrBlock=_CIDR, TagSpecifications=_tag_spec("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda v=vpc_id: _retry_dependency(lambda: ec2.delete_vpc(VpcId=v),
                                                      "InvalidVpcID.NotFound"))
    subnet_ids = []
    for zone, cidr in zip(zones[:2], _SUBNETS):
        sid = ec2.create_subnet(VpcId=vpc_id, CidrBlock=cidr, AvailabilityZone=zone,
                                TagSpecifications=_tag_spec("subnet", name))["Subnet"]["SubnetId"]
        ctx.on_cleanup(lambda s=sid: _retry_dependency(lambda: ec2.delete_subnet(SubnetId=s),
                                                       "InvalidSubnetID.NotFound"))
        subnet_ids.append(sid)
    sg_id = ec2.create_security_group(
        GroupName=name, Description="sim2real database group without ingress", VpcId=vpc_id,
        TagSpecifications=_tag_spec("security-group", name),
    )["GroupId"]
    ctx.on_cleanup(lambda g=sg_id: _retry_dependency(lambda: ec2.delete_security_group(GroupId=g),
                                                     "InvalidGroup.NotFound"))
    return vpc_id, subnet_ids, sg_id


def _instance(rds, ident: str) -> dict:
    return rds.describe_db_instances(DBInstanceIdentifier=ident)["DBInstances"][0]


def _delete_instance(rds, ident: str) -> None:
    try:
        rds.delete_db_instance(DBInstanceIdentifier=ident, SkipFinalSnapshot=True,
                               DeleteAutomatedBackups=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DBInstanceNotFound":
            raise

    def still_there() -> str:
        try:
            return _instance(rds, ident)["DBInstanceStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "DBInstanceNotFound":
                return ""
            raise

    _wait_for(still_there, lambda status: status == "", "the instance's deletion", 1500.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ModifyDBInstance reads Iops on a gp2 instance as a move to io1 and refuses it below io1's
    minimum storage, leaving the storage untouched; with storage at that minimum it is accepted.

    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/User_PIOPS.Increase.html
    """
    ec2 = ctx.client("ec2")
    rds = ctx.client("rds")
    name = ctx.unique_name("sim2real-xsvc-iops-")
    vpc_id, subnet_ids, sg_id = _own_network(ctx, ec2, name)

    rds.create_db_subnet_group(
        DBSubnetGroupName=name, DBSubnetGroupDescription="sim2real gp2 instance subnets",
        SubnetIds=subnet_ids, Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: rds.delete_db_subnet_group(DBSubnetGroupName=name),
                             "DBSubnetGroupNotFoundFault"))

    engine, small_gib, io1_gib, iops = "postgres", 20, 100, 3000
    rds.create_db_instance(
        DBInstanceIdentifier=name, Engine=engine, DBInstanceClass="db.t4g.micro",
        AllocatedStorage=small_gib, StorageType="gp2", MasterUsername="dbadmin",
        MasterUserPassword=f"P{uuid.uuid4().hex}", DBSubnetGroupName=name,
        VpcSecurityGroupIds=[sg_id], PubliclyAccessible=False, MultiAZ=False,
        BackupRetentionPeriod=0, Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _delete_instance(rds, name))
    ready = _wait_for(lambda: _instance(rds, name), lambda i: i["DBInstanceStatus"] == "available",
                      "the gp2 instance becoming available", _budget(ctx, 1200.0))
    assert (ready["StorageType"], ready["AllocatedStorage"]) == ("gp2", small_gib), (
        f"the instance has {ready['StorageType']!r} storage of {ready['AllocatedStorage']!r} GiB"
    )

    try:
        accepted = rds.modify_db_instance(DBInstanceIdentifier=name, Iops=iops,
                                          ApplyImmediately=True)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        raise AssertionError(f"Iops on a gp2 instance was accepted: {accepted['DBInstance']!r}")
    want = ("InvalidParameterCombination",
            f"Invalid storage size for engine name {engine} and storage type io1: {small_gib}")
    assert got == want, f"refusing Iops on gp2 answered {got!r}, expected {want!r}"

    after = _instance(rds, name)
    assert after["StorageType"] == "gp2", f"storage type became {after['StorageType']!r}"
    assert after["AllocatedStorage"] == small_gib, (
        f"allocated storage is {after['AllocatedStorage']!r}"
    )
    pending = after.get("PendingModifiedValues", {})
    assert "Iops" not in pending and "StorageType" not in pending, (
        f"the refused change left pending storage values: {pending!r}"
    )
    placed = after["DBSubnetGroup"]["VpcId"]
    assert placed == vpc_id, f"the instance sits in VPC {placed!r}, not the check's own"

    # Positive control: the same Iops with storage at io1's minimum is accepted as a move to io1.
    rds.modify_db_instance(DBInstanceIdentifier=name, Iops=iops, AllocatedStorage=io1_gib,
                           ApplyImmediately=True)
    moved = _wait_for(
        lambda: _instance(rds, name),
        lambda i: i["StorageType"] == "io1" and not i.get("PendingModifiedValues"),
        "the Iops change applying", _budget(ctx, 1200.0),
    )
    assert (moved["Iops"], moved["AllocatedStorage"]) == (iops, io1_gib), (
        f"after the move the instance has {moved['Iops']!r} IOPS on "
        f"{moved['AllocatedStorage']!r} GiB, expected {iops} on {io1_gib}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
