"""disassociate-address-by-public-ip-of-an-unassociated-vpc-address-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "disassociate-address-by-public-ip-of-an-unassociated-vpc-address-rejected"
GROUP = "elastic-ip"
SERVICES = ["ec2"]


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


def _wait_for(read, done, what: str, *, budget_s: float = 90.0):
    """Poll ``read()`` until ``done(value)``; raise naming the last value when the budget ends."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s}s; last read {value!r}")
        time.sleep(2)


def _refusal(fn) -> tuple:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _tagspec(kind: str, name: str) -> list:
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": name}]}]


def _address(ec2, allocation_id: str) -> dict:
    addrs = ec2.describe_addresses(AllocationIds=[allocation_id])["Addresses"]
    assert len(addrs) == 1, f"DescribeAddresses by AllocationId returned {len(addrs)} entries"
    return addrs[0]


def _eni_association(ec2, eni_id: str):
    enis = ec2.describe_network_interfaces(NetworkInterfaceIds=[eni_id])["NetworkInterfaces"]
    assert len(enis) == 1, f"DescribeNetworkInterfaces returned {len(enis)} entries for one id"
    return enis[0].get("Association")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DisassociateAddress by PublicIp frees an associated VPC Elastic IP from its network interface;
    repeated on the now-unassociated address it is refused with InvalidParameterValue.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DisassociateAddress.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-eip-pubip-")

    vpc_id = ec2.create_vpc(
        CidrBlock="10.61.0.0/16", TagSpecifications=_tagspec("vpc", name)
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), f"VPC id {vpc_id!r}"

    igw_id = ec2.create_internet_gateway(
        TagSpecifications=_tagspec("internet-gateway", name)
    )["InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(
        _teardown(
            lambda: ec2.delete_internet_gateway(InternetGatewayId=igw_id),
            "InvalidInternetGatewayID.NotFound",
        )
    )
    assert re.fullmatch(r"igw-[0-9a-f]{8,17}", igw_id), f"internet gateway id {igw_id!r}"
    ec2.attach_internet_gateway(InternetGatewayId=igw_id, VpcId=vpc_id)
    ctx.on_cleanup(
        _teardown(
            lambda: ec2.detach_internet_gateway(InternetGatewayId=igw_id, VpcId=vpc_id),
            "Gateway.NotAttached",
            "InvalidInternetGatewayID.NotFound",
        )
    )

    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
    )
    assert zones, "the region reports no available Availability Zone"
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id,
        CidrBlock="10.61.1.0/24",
        AvailabilityZone=zones[0],
        TagSpecifications=_tagspec("subnet", name),
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(
        _teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound")
    )
    assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", subnet_id), f"subnet id {subnet_id!r}"

    eni_id = ec2.create_network_interface(
        SubnetId=subnet_id, TagSpecifications=_tagspec("network-interface", name)
    )["NetworkInterface"]["NetworkInterfaceId"]
    ctx.on_cleanup(
        _teardown(
            lambda: ec2.delete_network_interface(NetworkInterfaceId=eni_id),
            "InvalidNetworkInterfaceID.NotFound",
        )
    )
    assert re.fullmatch(r"eni-[0-9a-f]{8,17}", eni_id), f"network interface id {eni_id!r}"

    alloc = ec2.allocate_address(Domain="vpc", TagSpecifications=_tagspec("elastic-ip", name))
    allocation_id, public_ip = alloc["AllocationId"], alloc["PublicIp"]
    ctx.on_cleanup(
        _teardown(
            lambda: ec2.release_address(AllocationId=allocation_id),
            "InvalidAllocationID.NotFound",
        )
    )
    assert re.fullmatch(r"eipalloc-[0-9a-f]{8,17}", allocation_id), (
        f"allocation id {allocation_id!r}"
    )
    assert re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", public_ip), f"public ip {public_ip!r}"

    association_id = ec2.associate_address(
        AllocationId=allocation_id, NetworkInterfaceId=eni_id
    )["AssociationId"]
    ctx.on_cleanup(
        _teardown(
            lambda: ec2.disassociate_address(AssociationId=association_id),
            "InvalidAssociationID.NotFound",
        )
    )
    assert re.fullmatch(r"eipassoc-[0-9a-f]{8,17}", association_id), (
        f"association id {association_id!r}"
    )

    bound = _wait_for(
        lambda: _address(ec2, allocation_id),
        lambda a: a.get("AssociationId") == association_id,
        "the address showing its association",
    )
    assert bound.get("NetworkInterfaceId") == eni_id, (
        "the associated address does not name the interface it was associated with"
    )
    eni_assoc = _wait_for(
        lambda: _eni_association(ec2, eni_id),
        lambda a: bool(a) and a.get("PublicIp") == public_ip,
        "the interface showing the Elastic IP",
    )
    assert eni_assoc.get("AllocationId") == allocation_id, (
        "the interface's association does not name the allocation that was associated"
    )

    ec2.disassociate_address(PublicIp=public_ip)

    freed = _wait_for(
        lambda: _address(ec2, allocation_id),
        lambda a: "AssociationId" not in a,
        "the address losing its association",
    )
    assert "NetworkInterfaceId" not in freed, (
        f"a disassociated address still carries fields {sorted(freed)!r}"
    )
    assert freed["PublicIp"] == public_ip, (
        "the allocation now reports a different public address than the one allocated"
    )
    _wait_for(
        lambda: _eni_association(ec2, eni_id),
        lambda a: not a,
        "the interface dropping the Elastic IP",
    )

    got = _refusal(lambda: ec2.disassociate_address(PublicIp=public_ip))
    assert got == (
        "InvalidParameterValue",
        "You must specify an association id when unmapping an address from a VPC instance",
    ), f"disassociating an unassociated VPC address by PublicIp gave {got!r}"
    after = _address(ec2, allocation_id)
    assert "AssociationId" not in after and after["PublicIp"] == public_ip, (
        f"after the refused call the address carries fields {sorted(after)!r}"
    )
    assert after.get("AllocationId") == allocation_id, "the refused call changed the allocation"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
