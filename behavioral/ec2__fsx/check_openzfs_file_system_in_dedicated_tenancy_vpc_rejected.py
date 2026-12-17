"""openzfs-file-system-in-dedicated-tenancy-vpc-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "openzfs-file-system-in-dedicated-tenancy-vpc-rejected"
GROUP = "vpc-tenancy"
SERVICES = ["ec2", "fsx"]

_VPC_CIDR = "10.73.0.0/16"
_SUBNET_CIDR = "10.73.16.0/24"
_ZFS_GIB = 64
_ZFS_MBPS = 64
_FS_READY_TIMEOUT_S = 1200.0
_FS_GONE_TIMEOUT_S = 900.0
_ENI_RELEASE_TIMEOUT_S = 300.0
_DEDICATED_REFUSAL = (
    "BadRequest",
    "Cannot create file system with a subnet whose VPC has dedicated tenancy enabled. "
    "Please use a VPC without dedicated tenancy to create your file system.",
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _shaped(pattern: str, value, what: str) -> str:
    """Return ``value`` after asserting it matches ``pattern`` in full."""
    assert isinstance(value, str) and re.fullmatch(pattern, value), f"{what} reads {value!r}"
    return value


def _budget_s(ctx, want: float) -> float:
    left = ctx.time_left()
    return want if left is None else max(5.0, min(want, left - 60.0))


def _poll(read, done, budget_s: float, what: str):
    """Call ``read()`` until ``done(value)``; back off from 2 s to 30 s; raise at the deadline."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _fs_lifecycle(fsx, fs_id: str) -> str:
    try:
        return fsx.describe_file_systems(FileSystemIds=[fs_id])["FileSystems"][0]["Lifecycle"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "FileSystemNotFound":
            return "GONE"
        raise


def _delete_fs(fsx, fs_id: str, budget_s: float) -> None:
    """Delete the file system with no final backup unless already deleting; wait until gone."""
    if _fs_lifecycle(fsx, fs_id) not in ("DELETING", "GONE"):
        fsx.delete_file_system(FileSystemId=fs_id,
                               OpenZFSConfiguration={"SkipFinalBackup": True})
    _poll(lambda: _fs_lifecycle(fsx, fs_id), lambda s: s == "GONE", budget_s,
          f"file system {fs_id} deletion")


def _delete_after_enis(ec2, subnet_id: str, undo, budget_s: float) -> None:
    """Wait for the subnet's network interfaces to be released, then run ``undo`` once."""
    _poll(lambda: ec2.describe_network_interfaces(
        Filters=[{"Name": "subnet-id", "Values": [subnet_id]}])["NetworkInterfaces"],
        lambda enis: enis == [], budget_s, f"release of the network interfaces in {subnet_id}")
    undo()


def _file_systems_in(fsx, vpc_id: str) -> list:
    pages = fsx.get_paginator("describe_file_systems").paginate()
    return sorted(f["FileSystemId"] for page in pages for f in page["FileSystems"]
                  if f.get("VpcId") == vpc_id)


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """FSx refuses a file system in a subnet of a dedicated-tenancy VPC, and creates none there.

    Once EC2 moves the VPC to default tenancy, the identical create succeeds in that subnet.
    """
    ec2 = ctx.client("ec2")
    fsx = ctx.client("fsx")
    name = ctx.unique_name("sim2real-xsvc-zft-")

    def tag_spec(kind):
        return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": name}]}]

    vpc_id = ec2.create_vpc(CidrBlock=_VPC_CIDR, InstanceTenancy="dedicated",
                            TagSpecifications=tag_spec("vpc"))["Vpc"]["VpcId"]
    _shaped(r"vpc-[0-9a-f]{8,17}", vpc_id, "the new VPC id")
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])
    assert zones, "the Region reports no available Availability Zone"
    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock=_SUBNET_CIDR, AvailabilityZone=zones[0],
                                  TagSpecifications=tag_spec("subnet"))["Subnet"]["SubnetId"]
    _shaped(r"subnet-[0-9a-f]{8,17}", subnet_id, "the new subnet id")
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id),
                             "InvalidSubnetID.NotFound"))
    sg_id = ec2.create_security_group(
        GroupName=name, Description="sim2real openzfs clients", VpcId=vpc_id,
        TagSpecifications=tag_spec("security-group"))["GroupId"]
    _shaped(r"sg-[0-9a-f]{8,17}", sg_id, "the new security group id")
    ctx.on_cleanup(_teardown(lambda: _delete_after_enis(
        ec2, subnet_id, lambda: ec2.delete_security_group(GroupId=sg_id),
        _budget_s(ctx, _ENI_RELEASE_TIMEOUT_S)), "InvalidGroup.NotFound"))
    # OpenZFS requires NFS from its clients; here only members of the one group.
    ec2.authorize_security_group_ingress(GroupId=sg_id, IpPermissions=[
        {"IpProtocol": "tcp", "FromPort": lo, "ToPort": hi,
         "UserIdGroupPairs": [{"GroupId": sg_id}]}
        for lo, hi in ((111, 111), (2049, 2049), (20001, 20003))])
    tenancy = ec2.describe_vpcs(VpcIds=[vpc_id])["Vpcs"][0]["InstanceTenancy"]
    assert tenancy == "dedicated", f"the VPC reads tenancy {tenancy!r}, expected 'dedicated'"

    created = []

    def create():
        fs = fsx.create_file_system(
            FileSystemType="OPENZFS", StorageCapacity=_ZFS_GIB, StorageType="SSD",
            SubnetIds=[subnet_id], SecurityGroupIds=[sg_id],
            OpenZFSConfiguration={"DeploymentType": "SINGLE_AZ_1",
                                  "ThroughputCapacity": _ZFS_MBPS,
                                  "AutomaticBackupRetentionDays": 0},
            Tags=[{"Key": "sim2real", "Value": name}])["FileSystem"]
        created.append(fs["FileSystemId"])
        ctx.on_cleanup(_teardown(
            lambda f=fs["FileSystemId"]: _delete_fs(fsx, f, _budget_s(ctx, _FS_GONE_TIMEOUT_S)),
            "FileSystemNotFound"))
        return fs

    try:
        accepted = create()
    except ClientError as exc:
        refused = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        raise AssertionError(f"the create in a dedicated-tenancy VPC was accepted: {accepted!r}")
    assert refused == _DEDICATED_REFUSAL, f"the refused create answered {refused!r}"
    assert created == [], f"the refused create still returned file systems {created!r}"
    present = _file_systems_in(fsx, vpc_id)
    assert present == [], f"file systems exist in the dedicated-tenancy VPC: {present!r}"

    # The one break undone: EC2 moves the VPC to default tenancy, and the same create succeeds.
    ec2.modify_vpc_tenancy(VpcId=vpc_id, InstanceTenancy="default")
    _poll(lambda: ec2.describe_vpcs(VpcIds=[vpc_id])["Vpcs"][0]["InstanceTenancy"],
          lambda t: t == "default", _budget_s(ctx, 60.0), "the VPC reading default tenancy")
    fs_id = _shaped(r"fs-[0-9a-f]{8,}", create()["FileSystemId"], "the new file system id")
    _poll(lambda: _fs_lifecycle(fsx, fs_id), lambda s: s in ("AVAILABLE", "FAILED"),
          _budget_s(ctx, _FS_READY_TIMEOUT_S), f"file system {fs_id} AVAILABLE")
    held = fsx.describe_file_systems(FileSystemIds=[fs_id])["FileSystems"][0]
    got = (held["Lifecycle"], held["VpcId"], held["SubnetIds"])
    assert got == ("AVAILABLE", vpc_id, [subnet_id]), f"the accepted file system reads {got!r}"
    present = _file_systems_in(fsx, vpc_id)
    assert present == [fs_id], f"file systems in the VPC after the restore: {present!r}"

    _delete_fs(fsx, fs_id, _budget_s(ctx, _FS_GONE_TIMEOUT_S))


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
