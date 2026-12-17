"""efs-location-describes-access-point-role-and-tls-it-was-created-with."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "efs-location-describes-access-point-role-and-tls-it-was-created-with"
GROUP = "locations"
SERVICES = ["datasync"]

_TAG = [{"Key": "sim2real", "Value": CHECK}]


def _cap(ctx, want_s: float) -> float:
    left = ctx.time_left()
    return want_s if left is None else max(5.0, min(want_s, left - 90.0))


def _quiet(fn, *absent: str):
    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent:
                raise

    return call


def _wait_for(read, done, limit_s: float, what: str):
    stop = time.monotonic() + limit_s
    last = read()
    while not done(last):
        if time.monotonic() > stop:
            raise AssertionError(f"{what} not reached within {limit_s:.0f}s; last read {last!r}")
        time.sleep(2)
        last = read()
    return last


def _refused(fn) -> tuple:
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned {out!r}")


def _held_delete(fn, busy: str, attempts: int = 8):
    """Deletes a network resource, waiting with backoff while an interface still holds it."""
    def call() -> None:
        pause = 2.0
        for n in range(attempts):
            try:
                fn()
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code.endswith(".NotFound"):
                    return
                if code != busy or n == attempts - 1:
                    raise
            time.sleep(pause)
            pause = min(pause * 2, 30.0)

    return call


def _mount_target_gone(efs, fs_id: str) -> bool:
    try:
        return not efs.describe_mount_targets(FileSystemId=fs_id)["MountTargets"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "FileSystemNotFound":
            return True
        raise


def _uris(ds) -> list:
    """Every LocationUri ListLocations returns, across its pages."""
    found, token = [], None
    for _ in range(20):
        page = ds.list_locations(MaxResults=100, **({"NextToken": token} if token else {}))
        found.extend(entry["LocationUri"] for entry in page["Locations"])
        token = page.get("NextToken")
        if not token:
            break
    return found


def _efs_absent(fn, code: str):
    """True once ``fn`` is refused with ``code``; any other refusal raises."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == code:
            return True
        raise
    return False


def _drop_file_system(efs, fs_id: str) -> None:
    """Mount targets go first; the file system refuses deletion while one remains."""
    for mt in efs.describe_mount_targets(FileSystemId=fs_id)["MountTargets"]:
        _quiet(lambda m=mt["MountTargetId"]: efs.delete_mount_target(MountTargetId=m), "MountTargetNotFound")()
    _wait_for(lambda: _mount_target_gone(efs, fs_id), bool, 240.0, "mount targets deleted")
    efs.delete_file_system(FileSystemId=fs_id)


@tags("axis:happy-path", "cap:c2", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An EFS location reads back the access point, role, TLS 1.2 setting, subnet, security group and
    mount path it was created with; naming an access point without TLS is refused first.

    Reference: https://docs.aws.amazon.com/datasync/latest/userguide/create-efs-location.html
    """
    ec2, efs, iam, ds = ctx.client("ec2"), ctx.client("efs"), ctx.client("iam"), ctx.client("datasync")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]

    vpc = ec2.create_vpc(CidrBlock="10.83.0.0/16", TagSpecifications=[
        {"ResourceType": "vpc", "Tags": _TAG + [{"Key": "Name", "Value": ctx.unique_name("sim2real-dsefs-")}]}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_held_delete(lambda: ec2.delete_vpc(VpcId=vpc), "DependencyViolation"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc), f"CreateVpc returned {vpc!r}, not a VPC id"
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}, {"Name": "zone-type", "Values": ["availability-zone"]}]
    )["AvailabilityZones"])
    assert zones, "the region lists no available Availability Zone"
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.83.1.0/24", AvailabilityZone=zones[0],
                               TagSpecifications=[{"ResourceType": "subnet", "Tags": _TAG}])["Subnet"]["SubnetId"]
    ctx.on_cleanup(_held_delete(lambda: ec2.delete_subnet(SubnetId=subnet), "DependencyViolation"))
    assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", subnet), f"CreateSubnet returned {subnet!r}, not a subnet id"
    sg = ec2.create_security_group(VpcId=vpc, GroupName=ctx.unique_name("sim2real-dsefs-"),
                                   Description="sim2real NFS between DataSync and the mount target",
                                   TagSpecifications=[{"ResourceType": "security-group", "Tags": _TAG}])["GroupId"]
    ctx.on_cleanup(_held_delete(lambda: ec2.delete_security_group(GroupId=sg), "DependencyViolation"))
    assert re.fullmatch(r"sg-[0-9a-f]{8,17}", sg), f"CreateSecurityGroup returned {sg!r}, not a group id"
    ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[
        {"IpProtocol": "tcp", "FromPort": 2049, "ToPort": 2049, "UserIdGroupPairs": [{"GroupId": sg}]}])

    fs = efs.create_file_system(CreationToken=ctx.unique_name("sim2real-dsefs-"), Encrypted=True,
                                Tags=_TAG + [{"Key": "Name", "Value": ctx.unique_name("sim2real-dsefs-")}])
    fs_id, fs_arn = fs["FileSystemId"], fs["FileSystemArn"]
    ctx.on_cleanup(_quiet(lambda: _drop_file_system(efs, fs_id), "FileSystemNotFound"))
    assert re.fullmatch(r"fs-[0-9a-f]{8,40}", fs_id), f"CreateFileSystem returned {fs_id!r}, not a file system id"
    assert re.fullmatch(rf"arn:{partition}:elasticfilesystem:{re.escape(ctx.region)}:{ctx.account}:file-system/{fs_id}",
                        fs_arn), f"CreateFileSystem returned an ARN of unexpected shape: {fs_arn!r}"
    _wait_for(lambda: efs.describe_file_systems(FileSystemId=fs_id)["FileSystems"][0]["LifeCycleState"],
              lambda s: s == "available", _cap(ctx, 180.0), "file system available")
    mt = efs.create_mount_target(FileSystemId=fs_id, SubnetId=subnet, SecurityGroups=[sg])["MountTargetId"]
    ctx.on_cleanup(_quiet(lambda: efs.delete_mount_target(MountTargetId=mt), "MountTargetNotFound"))
    assert re.fullmatch(r"fsmt-[0-9a-f]{8,40}", mt), f"CreateMountTarget returned {mt!r}, not a mount target id"
    ap = efs.create_access_point(FileSystemId=fs_id, ClientToken=ctx.unique_name("sim2real-dsefs-")[:64],
                                 Tags=_TAG)
    ap_id, ap_arn = ap["AccessPointId"], ap["AccessPointArn"]
    ctx.on_cleanup(_quiet(lambda: efs.delete_access_point(AccessPointId=ap_id), "AccessPointNotFound"))
    assert re.fullmatch(r"fsap-[0-9a-f]{8,40}", ap_id), f"CreateAccessPoint returned {ap_id!r}, not an access point id"
    assert re.fullmatch(rf"arn:{partition}:elasticfilesystem:{re.escape(ctx.region)}:{ctx.account}:"
                        rf"access-point/{ap_id}", ap_arn), f"CreateAccessPoint returned {ap_arn!r}, not its ARN"

    role = ctx.unique_name("sim2real-dsefs-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "datasync.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust), Tags=_TAG)["Role"]["Arn"]
    ctx.on_cleanup(_quiet(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:{partition}:iam::{ctx.account}:role/{re.escape(role)}", role_arn), (
        f"CreateRole returned {role_arn!r}, not the ARN of the role it named"
    )

    _wait_for(lambda: efs.describe_mount_targets(MountTargetId=mt)["MountTargets"][0]["LifeCycleState"],
              lambda s: s == "available", _cap(ctx, 300.0), "mount target available")
    _wait_for(lambda: efs.describe_access_points(AccessPointId=ap_id)["AccessPoints"][0]["LifeCycleState"],
              lambda s: s == "available", _cap(ctx, 120.0), "access point available")

    ec2_config = {"SubnetArn": f"arn:{partition}:ec2:{ctx.region}:{ctx.account}:subnet/{subnet}",
                  "SecurityGroupArns": [f"arn:{partition}:ec2:{ctx.region}:{ctx.account}:security-group/{sg}"]}
    common = {"EfsFilesystemArn": fs_arn, "Ec2Config": ec2_config, "Subdirectory": "/landing/", "Tags": _TAG,
              "AccessPointArn": ap_arn, "FileSystemAccessRoleArn": role_arn}
    uri = f"efs://{ctx.region}.{fs_id}/landing/"

    refusal = _refused(lambda: ds.create_location_efs(InTransitEncryption="NONE", **common))
    assert refusal == (
        "InvalidRequestException",
        "Invalid parameter: AccessPointArn can only be specified when InTransitEncryption is configured as TLS1_2.",
    ), (
        f"an access point with InTransitEncryption NONE drew {refusal!r}"
    )
    assert uri not in _uris(ds), "ListLocations shows a location for this file system after the refused create"

    loc = ds.create_location_efs(InTransitEncryption="TLS1_2", **common)["LocationArn"]
    ctx.on_cleanup(_quiet(lambda: ds.delete_location(LocationArn=loc), "InvalidRequestException"))
    assert re.fullmatch(rf"arn:{partition}:datasync:{re.escape(ctx.region)}:{ctx.account}:location/loc-[0-9a-z]{{17}}",
                        loc), f"CreateLocationEfs returned {loc!r}, not a location ARN"

    assert _uris(ds).count(uri) == 1, "ListLocations does not show the one location created with TLS1_2"

    seen = ds.describe_location_efs(LocationArn=loc)
    assert seen["LocationArn"] == loc, f"described {seen['LocationArn']!r}, asked for {loc!r}"
    assert seen.get("AccessPointArn") == ap_arn, f"AccessPointArn reads {seen.get('AccessPointArn')!r}"
    assert seen.get("FileSystemAccessRoleArn") == role_arn, (
        f"FileSystemAccessRoleArn reads {seen.get('FileSystemAccessRoleArn')!r}, expected the role it was created with"
    )
    assert seen.get("InTransitEncryption") == "TLS1_2", f"InTransitEncryption reads {seen.get('InTransitEncryption')!r}"
    assert seen["Ec2Config"] == ec2_config, f"Ec2Config reads {seen['Ec2Config']!r}, expected {ec2_config!r}"
    assert seen["LocationUri"] == uri, (
        f"LocationUri reads {seen['LocationUri']!r}, expected the file system and /landing/ mount path"
    )

    ds.delete_location(LocationArn=loc)
    gone = _refused(lambda: ds.describe_location_efs(LocationArn=loc))
    assert gone == ("InvalidRequestException", f"Location {loc} is not found."), f"describing the deleted location drew {gone!r}"
    efs.delete_access_point(AccessPointId=ap_id)
    _wait_for(lambda: _efs_absent(lambda: efs.describe_access_points(AccessPointId=ap_id), "AccessPointNotFound"),
              bool, _cap(ctx, 60.0), "the deleted access point answering AccessPointNotFound")
    _drop_file_system(efs, fs_id)
    _wait_for(lambda: _efs_absent(lambda: efs.describe_file_systems(FileSystemId=fs_id), "FileSystemNotFound"),
              bool, _cap(ctx, 180.0), "the deleted file system answering FileSystemNotFound")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
