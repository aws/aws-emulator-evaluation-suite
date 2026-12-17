"""dual-stack-mount-target-addresses-match-its-network-interface."""
from __future__ import annotations

import ipaddress
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "dual-stack-mount-target-addresses-match-its-network-interface"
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


def _wait(probe, done, what, *, budget_s=300.0):
    """Poll ``probe()`` until ``done(result)``; read first, then sleep 2 s between reads."""
    deadline = time.monotonic() + budget_s
    while True:
        last = probe()
        if done(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s}s; last read {last!r}")
        time.sleep(2)


def _ipv6_block(ec2, vpc_id):
    vpc = ec2.describe_vpcs(VpcIds=[vpc_id])["Vpcs"][0]
    for assoc in vpc.get("Ipv6CidrBlockAssociationSet", []):
        if assoc["Ipv6CidrBlockState"]["State"] == "associated":
            return assoc["Ipv6CidrBlock"]
    return None


def _delete_mount_target(efs, ec2, mt_id, eni_id):
    """Delete the mount target and wait until both it and its interface are gone."""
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

    _wait(gone, bool, f"deletion of mount target {mt_id}", budget_s=240)
    _wait(
        lambda: ec2.describe_network_interfaces(
            Filters=[{"Name": "network-interface-id", "Values": [eni_id]}]
        )["NetworkInterfaces"],
        lambda found: found == [],
        f"release of interface {eni_id}",
        budget_s=240,
    )


def _delete_file_system(efs, fs_id):
    efs.delete_file_system(FileSystemId=fs_id)

    def gone():
        try:
            efs.describe_file_systems(FileSystemId=fs_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "FileSystemNotFound":
                return True
            raise
        return False

    _wait(gone, bool, f"deletion of file system {fs_id}", budget_s=240)


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A DUAL_STACK mount target reports an IPv4 and an IPv6 address from its subnet, and the
    network interface EFS places in EC2 carries exactly those two addresses.

    Reference: https://docs.aws.amazon.com/efs/latest/APIReference/API_CreateMountTarget.html
    """
    ec2 = ctx.client("ec2")
    efs = ctx.client("efs")
    name = ctx.unique_name("sim2real-xsvc-efsds-")
    tag_list = [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": CHECK}]

    vpc_id = ec2.create_vpc(
        CidrBlock="10.81.0.0/16",
        AmazonProvidedIpv6CidrBlock=True,
        TagSpecifications=[{"ResourceType": "vpc", "Tags": tag_list}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    vpc_v6 = _wait(lambda: _ipv6_block(ec2, vpc_id), bool, "IPv6 block association", budget_s=120)
    subnet_v6 = str(next(ipaddress.ip_network(vpc_v6).subnets(new_prefix=64)))

    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[
                {"Name": "state", "Values": ["available"]},
                {"Name": "zone-type", "Values": ["availability-zone"]},
            ]
        )["AvailabilityZones"]
    )
    assert zones, "the Region listed no available Availability Zone"
    subnet = ec2.create_subnet(
        VpcId=vpc_id,
        CidrBlock="10.81.4.0/24",
        Ipv6CidrBlock=subnet_v6,
        AvailabilityZone=zones[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": tag_list}],
    )["Subnet"]
    subnet_id = subnet["SubnetId"]
    ctx.on_cleanup(
        _teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound")
    )
    sg_id = ec2.create_security_group(
        GroupName=name,
        Description="sim2real NFS mount target group",
        VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": tag_list}],
    )["GroupId"]
    ctx.on_cleanup(
        _teardown(lambda: ec2.delete_security_group(GroupId=sg_id), "InvalidGroup.NotFound")
    )

    fs_id = efs.create_file_system(CreationToken=name, Tags=tag_list)["FileSystemId"]
    ctx.on_cleanup(_teardown(lambda: _delete_file_system(efs, fs_id), "FileSystemNotFound"))
    _wait(
        lambda: efs.describe_file_systems(FileSystemId=fs_id)["FileSystems"][0]["LifeCycleState"],
        lambda state: state == "available",
        f"file system {fs_id} becoming available",
    )

    created = efs.create_mount_target(
        FileSystemId=fs_id, SubnetId=subnet_id, SecurityGroups=[sg_id], IpAddressType="DUAL_STACK"
    )
    mt_id = created["MountTargetId"]
    eni_id = created["NetworkInterfaceId"]
    ctx.on_cleanup(lambda: _delete_mount_target(efs, ec2, mt_id, eni_id))

    v4 = created.get("IpAddress")
    v6 = created.get("Ipv6Address")
    assert v4 is not None and v6 is not None, (
        f"a DUAL_STACK mount target must report both addresses; got IpAddress={v4!r} "
        f"Ipv6Address={v6!r}"
    )
    assert ipaddress.ip_address(v4) in ipaddress.ip_network("10.81.4.0/24"), (
        f"IpAddress {v4!r} is outside the subnet's IPv4 block 10.81.4.0/24"
    )
    assert ipaddress.ip_address(v6) in ipaddress.ip_network(subnet_v6), (
        f"Ipv6Address {v6!r} is outside the subnet's IPv6 block {subnet_v6!r}"
    )

    described = _wait(
        lambda: efs.describe_mount_targets(MountTargetId=mt_id)["MountTargets"][0],
        lambda mt: mt["LifeCycleState"] == "available",
        f"mount target {mt_id} becoming available",
    )
    assert (described.get("IpAddress"), described.get("Ipv6Address")) == (v4, v6), (
        f"DescribeMountTargets reports {described.get('IpAddress')!r} and "
        f"{described.get('Ipv6Address')!r}, but CreateMountTarget returned {v4!r} and {v6!r}"
    )

    enis = ec2.describe_network_interfaces(NetworkInterfaceIds=[eni_id])["NetworkInterfaces"]
    assert len(enis) == 1, f"EC2 returned {len(enis)} interfaces for the mount target's interface"
    eni = enis[0]
    assert eni["SubnetId"] == subnet_id and eni["VpcId"] == vpc_id, (
        f"the interface sits in {eni['SubnetId']!r}/{eni['VpcId']!r}, not the requested subnet"
    )
    assert eni["PrivateIpAddress"] == v4, (
        f"the interface's private IPv4 is {eni['PrivateIpAddress']!r}, the mount target's is {v4!r}"
    )
    eni_v6 = [ipaddress.ip_address(a["Ipv6Address"]) for a in eni.get("Ipv6Addresses", [])]
    assert eni_v6 == [ipaddress.ip_address(v6)], (
        f"the interface carries IPv6 addresses {[str(a) for a in eni_v6]!r}, expected only {v6!r}"
    )
    assert [g["GroupId"] for g in eni["Groups"]] == [sg_id], (
        f"the interface carries groups {eni['Groups']!r}, expected only the requested group"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
