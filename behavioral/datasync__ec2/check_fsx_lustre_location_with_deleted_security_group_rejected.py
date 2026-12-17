"""fsx-lustre-location-with-deleted-security-group-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fsx-lustre-location-with-deleted-security-group-rejected"
GROUP = "fsx-locations"
SERVICES = ["datasync", "ec2"]

_VPC_CIDR = "10.74.0.0/16"
_SUBNET_CIDR = "10.74.2.0/24"
_LUSTRE_GIB = 1200
_FS_READY_TIMEOUT_S = 1200.0
_FS_GONE_TIMEOUT_S = 900.0
_ENI_RELEASE_TIMEOUT_S = 300.0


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
    """Delete the file system unless already deleting, then wait until it no longer exists."""
    if _fs_lifecycle(fsx, fs_id) not in ("DELETING", "GONE"):
        fsx.delete_file_system(FileSystemId=fs_id)
    _poll(lambda: _fs_lifecycle(fsx, fs_id), lambda s: s == "GONE", budget_s,
          f"file system {fs_id} deletion")


def _delete_after_enis(ec2, subnet_id: str, undo, budget_s: float) -> None:
    """Wait for the subnet's network interfaces to be released, then run ``undo`` once."""
    _poll(lambda: ec2.describe_network_interfaces(
        Filters=[{"Name": "subnet-id", "Values": [subnet_id]}])["NetworkInterfaces"],
        lambda enis: enis == [], budget_s, f"release of the network interfaces in {subnet_id}")
    undo()


def _delete_location(ds, arn: str) -> None:
    """Delete a DataSync location; only DataSync's own not-found answer for it means gone."""
    try:
        ds.delete_location(LocationArn=arn)
    except ClientError as exc:
        err = exc.response["Error"]
        gone = ("InvalidRequestException", f"Location {arn.rsplit('/', 1)[-1]} is not found.")
        if (err["Code"], err["Message"]) != gone:
            raise


def _locations_on(ds, prefix: str) -> list:
    pages = ds.get_paginator("list_locations").paginate(
        Filters=[{"Name": "LocationUri", "Values": [prefix], "Operator": "BeginsWith"}])
    return sorted(loc["LocationArn"] for page in pages for loc in page["Locations"])


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A Lustre location naming a security group EC2 has deleted is refused, and none exists.

    The same create naming the file system's own live security group succeeds and lists.
    Reference: https://docs.aws.amazon.com/datasync/latest/userguide/create-lustre-location.html
    """
    ec2 = ctx.client("ec2")
    fsx = ctx.client("fsx")
    ds = ctx.client("datasync")
    name = ctx.unique_name("sim2real-xsvc-dsg-")

    def tag_spec(kind):
        return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": name}]}]

    vpc_id = ec2.create_vpc(CidrBlock=_VPC_CIDR,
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
        GroupName=name, Description="sim2real lustre location access", VpcId=vpc_id,
        TagSpecifications=tag_spec("security-group"))["GroupId"]
    _shaped(r"sg-[0-9a-f]{8,17}", sg_id, "the new security group id")
    ctx.on_cleanup(_teardown(lambda: _delete_after_enis(
        ec2, subnet_id, lambda: ec2.delete_security_group(GroupId=sg_id),
        _budget_s(ctx, _ENI_RELEASE_TIMEOUT_S)), "InvalidGroup.NotFound"))
    ec2.authorize_security_group_ingress(GroupId=sg_id, IpPermissions=[{
        "IpProtocol": "tcp", "FromPort": 988, "ToPort": 988,
        "UserIdGroupPairs": [{"GroupId": sg_id}]}, {
        "IpProtocol": "tcp", "FromPort": 1018, "ToPort": 1023,
        "UserIdGroupPairs": [{"GroupId": sg_id}]}])
    gone_sg = ec2.create_security_group(
        GroupName=f"{name}-d", Description="sim2real deleted group", VpcId=vpc_id,
        TagSpecifications=tag_spec("security-group"))["GroupId"]
    _shaped(r"sg-[0-9a-f]{8,17}", gone_sg, "the second security group id")
    assert gone_sg != sg_id, f"both security groups read {sg_id!r}"
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=gone_sg),
                             "InvalidGroup.NotFound"))

    fs = fsx.create_file_system(
        FileSystemType="LUSTRE", StorageCapacity=_LUSTRE_GIB, SubnetIds=[subnet_id],
        SecurityGroupIds=[sg_id], LustreConfiguration={"DeploymentType": "SCRATCH_2"},
        Tags=[{"Key": "sim2real", "Value": name}])["FileSystem"]
    fs_id, fs_arn = fs["FileSystemId"], fs["ResourceARN"]
    _shaped(r"fs-[0-9a-f]{8,}", fs_id, "the new file system id")
    _shaped(rf"arn:[^:]+:fsx:{re.escape(ctx.region)}:{ctx.account}:file-system/{fs_id}",
            fs_arn, "the new file system ARN")
    ctx.on_cleanup(_teardown(
        lambda: _delete_fs(fsx, fs_id, _budget_s(ctx, _FS_GONE_TIMEOUT_S)), "FileSystemNotFound"))
    _poll(lambda: _fs_lifecycle(fsx, fs_id), lambda s: s in ("AVAILABLE", "FAILED"),
          _budget_s(ctx, _FS_READY_TIMEOUT_S), f"file system {fs_id} AVAILABLE")
    state = _fs_lifecycle(fsx, fs_id)
    assert state == "AVAILABLE", f"Lustre file system ended {state!r}, expected 'AVAILABLE'"

    partition = fs_arn.split(":")[1]

    def sg_arn(group):
        return f"arn:{partition}:ec2:{ctx.region}:{ctx.account}:security-group/{group}"

    ec2.delete_security_group(GroupId=gone_sg)
    _poll(lambda: ec2.describe_security_groups(
        Filters=[{"Name": "group-id", "Values": [gone_sg]}])["SecurityGroups"],
        lambda groups: groups == [], _budget_s(ctx, 60.0), f"security group {gone_sg} gone")

    def create(group):
        return ds.create_location_fsx_lustre(
            FsxFilesystemArn=fs_arn, SecurityGroupArns=[sg_arn(group)],
            Tags=[{"Key": "sim2real", "Value": name}])["LocationArn"]

    try:
        accepted = create(gone_sg)
    except ClientError as exc:
        refused = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        ctx.on_cleanup(lambda a=accepted: _delete_location(ds, a))
        raise AssertionError(f"a location naming a deleted group was created: {accepted!r}")
    want = ("InvalidRequestException",
            f"Invalid EC2 security group, ARN: {sg_arn(gone_sg)}, reason: Security group "
            f"{gone_sg} does not exist. Please provide a valid security group that allows "
            "access to your file system.")
    assert refused == want, f"the create naming a deleted group answered {refused!r}"
    prefix = f"fsxl://{ctx.region}.{fs_id}"
    assert _locations_on(ds, prefix) == [], "a location exists after the refused create"

    # The legal neighbour: the file system's own live group, everything else identical.
    loc_arn = create(sg_id)
    ctx.on_cleanup(lambda a=loc_arn: _delete_location(ds, a))
    _shaped(rf"arn:[^:]+:datasync:{re.escape(ctx.region)}:{ctx.account}"
            r":location/loc-[0-9a-z]{17}", loc_arn, "the accepted location ARN")
    loc = ds.describe_location_fsx_lustre(LocationArn=loc_arn)
    assert loc["SecurityGroupArns"] == [sg_arn(sg_id)], (
        f"the accepted location names groups {loc['SecurityGroupArns']!r}"
    )
    listed = _poll(lambda: _locations_on(ds, prefix), lambda arns: loc_arn in arns,
                   _budget_s(ctx, 60.0), "the accepted location listed")
    assert listed == [loc_arn], f"ListLocations under {prefix!r} found {listed!r}"

    _delete_location(ds, loc_arn)
    _delete_fs(fsx, fs_id, _budget_s(ctx, _FS_GONE_TIMEOUT_S))


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
