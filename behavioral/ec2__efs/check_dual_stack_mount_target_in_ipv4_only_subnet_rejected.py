"""dual-stack-mount-target-in-ipv4-only-subnet-rejected."""
from __future__ import annotations

import ipaddress
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "dual-stack-mount-target-in-ipv4-only-subnet-rejected"
GROUP = "mount-target-addressing"
SERVICES = ["ec2", "efs"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _poll(probe, done, what, *, budget_s=300.0):
    """Poll ``probe()`` until ``done(result)``; read first, then sleep 2 s between reads."""
    deadline = time.monotonic() + budget_s
    while True:
        last = probe()
        if done(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s}s; last read {last!r}")
        time.sleep(2)


def _interfaces_in(ec2, subnet_id):
    return ec2.describe_network_interfaces(
        Filters=[{"Name": "subnet-id", "Values": [subnet_id]}]
    )["NetworkInterfaces"]


def _mount_targets(efs, fs_id):
    return efs.describe_mount_targets(FileSystemId=fs_id)["MountTargets"]


def _remove_mount_target(efs, ec2, mt_id, subnet_id):
    """Delete the mount target, then wait until it and its interface are gone."""
    try:
        efs.delete_mount_target(MountTargetId=mt_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "MountTargetNotFound":
            raise

    def gone():
        try:
            efs.describe_mount_targets(MountTargetId=mt_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "MountTargetNotFound":
                return True
            raise
        return False

    _poll(gone, bool, f"deletion of mount target {mt_id}", budget_s=240)
    _poll(lambda: _interfaces_in(ec2, subnet_id), lambda f: f == [], "interface release", budget_s=240)


def _remove_file_system(efs, fs_id):
    efs.delete_file_system(FileSystemId=fs_id)

    def gone():
        try:
            efs.describe_file_systems(FileSystemId=fs_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "FileSystemNotFound":
                return True
            raise
        return False

    _poll(gone, bool, f"deletion of file system {fs_id}", budget_s=240)


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """EFS refuses a DUAL_STACK mount target in a subnet without an IPv6 block and places no
    interface there, while the same request succeeds in a dual-stack subnet of the same zone.

    Reference: https://docs.aws.amazon.com/efs/latest/APIReference/API_CreateMountTarget.html
    """
    ec2 = ctx.client("ec2")
    efs = ctx.client("efs")
    name = ctx.unique_name("sim2real-xsvc-efsv4-")
    tag_list = [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": CHECK}]

    vpc_id = ec2.create_vpc(
        CidrBlock="10.82.0.0/16",
        AmazonProvidedIpv6CidrBlock=True,
        TagSpecifications=[{"ResourceType": "vpc", "Tags": tag_list}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))

    def associated_block():
        vpc = ec2.describe_vpcs(VpcIds=[vpc_id])["Vpcs"][0]
        return [
            a["Ipv6CidrBlock"]
            for a in vpc.get("Ipv6CidrBlockAssociationSet", [])
            if a["Ipv6CidrBlockState"]["State"] == "associated"
        ]

    vpc_v6 = _poll(associated_block, bool, "IPv6 block association", budget_s=120)[0]
    zone = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[
                {"Name": "state", "Values": ["available"]},
                {"Name": "zone-type", "Values": ["availability-zone"]},
            ]
        )["AvailabilityZones"]
    )[0]

    v4_only = ec2.create_subnet(
        VpcId=vpc_id,
        CidrBlock="10.82.1.0/24",
        AvailabilityZone=zone,
        TagSpecifications=[{"ResourceType": "subnet", "Tags": tag_list}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(
        _teardown(lambda: ec2.delete_subnet(SubnetId=v4_only), "InvalidSubnetID.NotFound")
    )
    dual_block = str(next(ipaddress.ip_network(vpc_v6).subnets(new_prefix=64)))
    dual = ec2.create_subnet(
        VpcId=vpc_id,
        CidrBlock="10.82.2.0/24",
        Ipv6CidrBlock=dual_block,
        AvailabilityZone=zone,
        TagSpecifications=[{"ResourceType": "subnet", "Tags": tag_list}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=dual), "InvalidSubnetID.NotFound"))

    fs_id = efs.create_file_system(CreationToken=name, Tags=tag_list)["FileSystemId"]
    ctx.on_cleanup(_teardown(lambda: _remove_file_system(efs, fs_id), "FileSystemNotFound"))
    _poll(
        lambda: efs.describe_file_systems(FileSystemId=fs_id)["FileSystems"][0]["LifeCycleState"],
        lambda state: state == "available",
        f"file system {fs_id} becoming available",
    )

    def refused_create():
        resp = efs.create_mount_target(
            FileSystemId=fs_id, SubnetId=v4_only, IpAddressType="DUAL_STACK"
        )
        ctx.on_cleanup(lambda m=resp["MountTargetId"]: _remove_mount_target(efs, ec2, m, v4_only))
        return resp

    got = _refusal(refused_create)
    assert got == ("BadRequest", "The provided subnet does not have dual stack support"), (
        f"a DUAL_STACK mount target in an IPv4-only subnet was refused with {got!r}"
    )
    assert _mount_targets(efs, fs_id) == [], (
        f"the refused request left mount targets {_mount_targets(efs, fs_id)!r}"
    )
    assert _interfaces_in(ec2, v4_only) == [], (
        f"the refused request left interfaces {_interfaces_in(ec2, v4_only)!r} in the subnet"
    )

    control = efs.create_mount_target(FileSystemId=fs_id, SubnetId=dual, IpAddressType="DUAL_STACK")
    mt_id = control["MountTargetId"]
    ctx.on_cleanup(lambda: _remove_mount_target(efs, ec2, mt_id, dual))
    assert control["SubnetId"] == dual and control.get("Ipv6Address"), (
        f"the dual-stack subnet's mount target came back as {control!r}"
    )
    interfaces = _poll(lambda: _interfaces_in(ec2, dual), bool, "the control's interface")
    assert [i["NetworkInterfaceId"] for i in interfaces] == [control["NetworkInterfaceId"]], (
        f"the dual-stack subnet holds interfaces {interfaces!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
