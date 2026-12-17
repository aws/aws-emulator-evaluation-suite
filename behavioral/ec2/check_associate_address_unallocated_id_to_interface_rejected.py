"""associate-address-unallocated-id-to-interface-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "associate-address-unallocated-id-to-interface-rejected"
GROUP = "elastic-ip"
SERVICES = ["ec2"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises with what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the association to be refused, but it returned {result!r}")


def _interface_association(ec2, eni_id: str):
    return ec2.describe_network_interfaces(NetworkInterfaceIds=[eni_id])["NetworkInterfaces"][0].get("Association")


def _until(read, done, what: str, budget_s: float = 60.0):
    """Poll ``read()`` until ``done`` holds; raise naming ``what`` and the last read on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        last = read()
        if done(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {last!r}")
        time.sleep(1)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AssociateAddress with a well-formed allocation id that was never allocated is refused with
    InvalidAllocationID.NotFound and leaves the network interface without a public address, while
    the account's own allocation associates to the same interface.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_AssociateAddress.html
    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/errors-overview.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-eipnf-")
    tag_spec = [{"Key": "sim2real", "Value": "1"}, {"Key": "Name", "Value": name}]

    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}, {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
    )
    assert zones, "the region reports no available availability zone"

    vpc_id = ec2.create_vpc(
        CidrBlock="10.72.0.0/16", TagSpecifications=[{"ResourceType": "vpc", "Tags": tag_spec}]
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), f"CreateVpc must return a vpc- id, got {vpc_id!r}"
    igw_id = ec2.create_internet_gateway(
        TagSpecifications=[{"ResourceType": "internet-gateway", "Tags": tag_spec}]
    )["InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_internet_gateway(InternetGatewayId=igw_id), "InvalidInternetGatewayID.NotFound"))
    assert re.fullmatch(r"igw-[0-9a-f]{8,17}", igw_id), f"CreateInternetGateway must return an igw- id, got {igw_id!r}"
    ec2.attach_internet_gateway(InternetGatewayId=igw_id, VpcId=vpc_id)
    ctx.on_cleanup(_teardown(
        lambda: ec2.detach_internet_gateway(InternetGatewayId=igw_id, VpcId=vpc_id),
        "Gateway.NotAttached",
    ))
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.72.1.0/24", AvailabilityZone=zones[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": tag_spec}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound"))
    assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", subnet_id), f"CreateSubnet must return a subnet- id, got {subnet_id!r}"
    eni_id = ec2.create_network_interface(
        SubnetId=subnet_id, Description=name,
        TagSpecifications=[{"ResourceType": "network-interface", "Tags": tag_spec}],
    )["NetworkInterface"]["NetworkInterfaceId"]
    ctx.on_cleanup(_teardown(
        lambda: ec2.delete_network_interface(NetworkInterfaceId=eni_id), "InvalidNetworkInterfaceID.NotFound"
    ))
    assert re.fullmatch(r"eni-[0-9a-f]{8,17}", eni_id), f"CreateNetworkInterface must return an eni- id, got {eni_id!r}"

    address = ec2.allocate_address(
        Domain="vpc", TagSpecifications=[{"ResourceType": "elastic-ip", "Tags": tag_spec}]
    )
    alloc_id = address["AllocationId"]
    ctx.on_cleanup(_teardown(lambda: ec2.release_address(AllocationId=alloc_id), "InvalidAllocationID.NotFound"))
    assert re.fullmatch(r"eipalloc-[0-9a-f]{8,17}", alloc_id), f"AllocateAddress must return an eipalloc- id, got {alloc_id!r}"

    # Same shape as a real allocation id, but a value this account never allocated.
    unallocated = "eipalloc-" + "f" * (len(alloc_id) - len("eipalloc-"))
    got = _refusal(lambda: ec2.associate_address(AllocationId=unallocated, NetworkInterfaceId=eni_id))
    want = ("InvalidAllocationID.NotFound", f"The allocation ID '{unallocated}' does not exist")
    assert got == want, f"an unallocated id must be refused as {want!r}, got {got!r}"
    assoc = _interface_association(ec2, eni_id)
    assert assoc is None, f"the refused association must leave the interface without one, got {assoc!r}"

    # Control: the account's own allocation associates to the same interface.
    association_id = ec2.associate_address(AllocationId=alloc_id, NetworkInterfaceId=eni_id)["AssociationId"]
    ctx.on_cleanup(_teardown(
        lambda: ec2.disassociate_address(AssociationId=association_id), "InvalidAssociationID.NotFound"
    ))
    assoc = _until(
        lambda: _interface_association(ec2, eni_id),
        lambda a: a is not None and a.get("AssociationId") == association_id,
        "the interface reporting the new association",
    )
    assert (assoc.get("PublicIp"), assoc.get("AllocationId")) == (address["PublicIp"], alloc_id), (
        f"the interface must carry the allocated address, got {assoc!r}"
    )
    listed = ec2.describe_addresses(AllocationIds=[alloc_id])["Addresses"][0]
    assert (listed.get("NetworkInterfaceId"), listed.get("AssociationId")) == (eni_id, association_id), (
        f"DescribeAddresses must report the association on the interface, got {listed!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
