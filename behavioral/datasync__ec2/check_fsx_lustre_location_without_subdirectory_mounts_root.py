"""fsx-lustre-location-without-subdirectory-mounts-root."""
from __future__ import annotations

import re
import time
from urllib.parse import urlparse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fsx-lustre-location-without-subdirectory-mounts-root"
GROUP = "fsx-locations"
SERVICES = ["datasync", "ec2"]

_VPC_CIDR = "10.71.0.0/16"
_SUBNET_CIDR = "10.71.4.0/24"
_LUSTRE_GIB = 1200
_FS_READY_TIMEOUT_S = 1200.0
_FS_GONE_TIMEOUT_S = 900.0
_ENI_RELEASE_TIMEOUT_S = 300.0
_NAMED_DIR = "/sim2real-in/"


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


def _list_location_arns(ds, uri: str) -> list:
    pages = ds.get_paginator("list_locations").paginate(
        Filters=[{"Name": "LocationUri", "Values": [uri], "Operator": "Equals"}])
    return sorted(loc["LocationArn"] for page in pages for loc in page["Locations"])


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A Lustre location created without Subdirectory mounts the file system root (/).

    A twin location naming a subdirectory on the same file system keeps that path instead.
    Reference: https://docs.aws.amazon.com/datasync/latest/userguide/create-lustre-location.html
    """
    ec2 = ctx.client("ec2")
    fsx = ctx.client("fsx")
    ds = ctx.client("datasync")
    name = ctx.unique_name("sim2real-xsvc-dsl-")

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
    # Lustre clients and servers talk among the members of the one group (ports 988, 1018-1023).
    ec2.authorize_security_group_ingress(GroupId=sg_id, IpPermissions=[{
        "IpProtocol": "tcp", "FromPort": 988, "ToPort": 988,
        "UserIdGroupPairs": [{"GroupId": sg_id}]}, {
        "IpProtocol": "tcp", "FromPort": 1018, "ToPort": 1023,
        "UserIdGroupPairs": [{"GroupId": sg_id}]}])

    fs = fsx.create_file_system(
        FileSystemType="LUSTRE", StorageCapacity=_LUSTRE_GIB, SubnetIds=[subnet_id],
        SecurityGroupIds=[sg_id], LustreConfiguration={"DeploymentType": "SCRATCH_2"},
        Tags=[{"Key": "sim2real", "Value": name}])["FileSystem"]
    fs_id, fs_arn = fs["FileSystemId"], fs["ResourceARN"]
    _shaped(r"fs-[0-9a-f]{8,}", fs_id, "the new file system id")
    _shaped(rf"arn:[^:]+:fsx:{re.escape(ctx.region)}:{ctx.account}:file-system/{fs_id}",
            fs_arn, "the new file system ARN")
    ctx.on_cleanup(_teardown(lambda: _delete_fs(fsx, fs_id, _budget_s(ctx, _FS_GONE_TIMEOUT_S)),
                             "FileSystemNotFound"))
    _poll(lambda: _fs_lifecycle(fsx, fs_id), lambda s: s in ("AVAILABLE", "FAILED"),
          _budget_s(ctx, _FS_READY_TIMEOUT_S), f"file system {fs_id} AVAILABLE")
    state = _fs_lifecycle(fsx, fs_id)
    assert state == "AVAILABLE", f"Lustre file system ended {state!r}, expected 'AVAILABLE'"

    partition = fs_arn.split(":")[1]
    sg_arn = f"arn:{partition}:ec2:{ctx.region}:{ctx.account}:security-group/{sg_id}"
    tags_in = [{"Key": "sim2real", "Value": name}]

    root_arn = ds.create_location_fsx_lustre(
        FsxFilesystemArn=fs_arn, SecurityGroupArns=[sg_arn], Tags=tags_in)["LocationArn"]
    ctx.on_cleanup(lambda a=root_arn: _delete_location(ds, a))
    named_arn = ds.create_location_fsx_lustre(
        FsxFilesystemArn=fs_arn, SecurityGroupArns=[sg_arn], Subdirectory=_NAMED_DIR,
        Tags=tags_in)["LocationArn"]
    ctx.on_cleanup(lambda a=named_arn: _delete_location(ds, a))
    location_arn = (rf"arn:[^:]+:datasync:{re.escape(ctx.region)}:{ctx.account}"
                    r":location/loc-[0-9a-z]{17}")
    for arn in (root_arn, named_arn):
        _shaped(location_arn, arn, "a new location ARN")
    assert root_arn != named_arn, f"both creates returned the one location {root_arn!r}"

    root = ds.describe_location_fsx_lustre(LocationArn=root_arn)
    named = ds.describe_location_fsx_lustre(LocationArn=named_arn)
    root_uri, named_uri = urlparse(root["LocationUri"]), urlparse(named["LocationUri"])
    got = (root_uri.scheme, root_uri.netloc, root_uri.path)
    want = ("fsxl", f"{ctx.region}.{fs_id}", "/")
    assert got == want, f"the location with no Subdirectory reads {root['LocationUri']!r}"
    got = (named_uri.scheme, named_uri.netloc, named_uri.path)
    want = ("fsxl", f"{ctx.region}.{fs_id}", _NAMED_DIR)
    assert got == want, f"the location under {_NAMED_DIR!r} reads {named['LocationUri']!r}"
    assert root["SecurityGroupArns"] == [sg_arn] and named["SecurityGroupArns"] == [sg_arn], (
        f"security groups read {root['SecurityGroupArns']!r} and {named['SecurityGroupArns']!r}"
    )

    # The root URI selects only the root location: the two are distinct mount paths.
    listed = _poll(lambda: _list_location_arns(ds, root["LocationUri"]),
                   lambda arns: root_arn in arns, _budget_s(ctx, 60.0), "the root location listed")
    assert listed == [root_arn], f"ListLocations for the root URI found {listed!r}"

    # The file system and the network the location names are the ones EC2 holds.
    groups = ec2.describe_security_groups(GroupIds=[sg_id])["SecurityGroups"]
    assert [g["VpcId"] for g in groups] == [vpc_id], f"security group reads {groups!r}"
    held = fsx.describe_file_systems(FileSystemIds=[fs_id])["FileSystems"][0]
    assert (held["SubnetIds"], held["VpcId"]) == ([subnet_id], vpc_id), (
        f"file system network reads {held['SubnetIds']!r} in {held['VpcId']!r}"
    )

    for arn in (named_arn, root_arn):
        ds.delete_location(LocationArn=arn)
    try:
        ds.describe_location_fsx_lustre(LocationArn=root_arn)
    except ClientError as exc:
        err = exc.response["Error"]
        assert (err["Code"], err["Message"]) == (
            "InvalidRequestException", f"Location {root_arn} is not found."), (
            f"reading the deleted location answered {err!r}")
    else:
        raise AssertionError("the deleted root location still describes")
    _delete_fs(fsx, fs_id, _budget_s(ctx, _FS_GONE_TIMEOUT_S))


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
