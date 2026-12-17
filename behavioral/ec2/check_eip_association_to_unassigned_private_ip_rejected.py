"""eip-association-to-unassigned-private-ip-rejected."""

from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "eip-association-to-unassigned-private-ip-rejected"
GROUP = "elastic-ip"
SERVICES = ["ec2"]

ASSIGNED_IP = "10.73.1.20"
UNASSIGNED_IP = "10.73.1.21"


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """AssociateAddress refuses a PrivateIpAddress the interface does not hold and binds nothing.

    The same call naming the interface's own address then succeeds and the binding is readable.
    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_AssociateAddress.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-eipbad-")
    tag_list = [{"Key": "sim2real", "Value": "1"}, {"Key": "Name", "Value": name}]
    spec = lambda kind: [{"ResourceType": kind, "Tags": tag_list}]  # noqa: E731

    vpc_id = ec2.create_vpc(CidrBlock="10.73.0.0/16", TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _gone_ok(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    igw_id = ec2.create_internet_gateway(
        TagSpecifications=spec("internet-gateway")
    )["InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(lambda: _gone_ok(lambda: ec2.delete_internet_gateway(InternetGatewayId=igw_id),
                                    "InvalidInternetGatewayID.NotFound"))
    ec2.attach_internet_gateway(InternetGatewayId=igw_id, VpcId=vpc_id)
    ctx.on_cleanup(lambda: _gone_ok(
        lambda: ec2.detach_internet_gateway(InternetGatewayId=igw_id, VpcId=vpc_id),
        "Gateway.NotAttached"))
    zone = min(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"])
    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.73.1.0/24", AvailabilityZone=zone,
                                  TagSpecifications=spec("subnet"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _gone_ok(lambda: ec2.delete_subnet(SubnetId=subnet_id),
                                    "InvalidSubnetID.NotFound"))
    eni_id = ec2.create_network_interface(
        SubnetId=subnet_id, PrivateIpAddress=ASSIGNED_IP, TagSpecifications=spec("network-interface"),
    )["NetworkInterface"]["NetworkInterfaceId"]
    ctx.on_cleanup(lambda: _gone_ok(lambda: ec2.delete_network_interface(NetworkInterfaceId=eni_id),
                                    "InvalidNetworkInterfaceID.NotFound"))
    assert re.fullmatch(r"eni-[0-9a-f]+", eni_id), f"bad interface id shape {eni_id!r}"

    alloc_id = ec2.allocate_address(Domain="vpc", TagSpecifications=spec("elastic-ip"))["AllocationId"]
    ctx.on_cleanup(lambda: _gone_ok(lambda: ec2.release_address(AllocationId=alloc_id),
                                    "InvalidAllocationID.NotFound"))
    assert re.fullmatch(r"eipalloc-[0-9a-f]+", alloc_id), f"bad allocation id shape {alloc_id!r}"

    code, message = _refusal(lambda: ec2.associate_address(
        AllocationId=alloc_id, NetworkInterfaceId=eni_id, PrivateIpAddress=UNASSIGNED_IP))
    want = ("InvalidParameterValue", f"{UNASSIGNED_IP} is not mapped to the interface {eni_id}")
    assert (code, message) == want, (
        f"AssociateAddress PrivateIpAddress={UNASSIGNED_IP}: expected {want!r}, got {(code, message)!r}"
    )
    address = ec2.describe_addresses(AllocationIds=[alloc_id])["Addresses"][0]
    assert "AssociationId" not in address and "NetworkInterfaceId" not in address, (
        f"the refused association must leave the address unbound, got {address!r}"
    )

    assoc_id = ec2.associate_address(
        AllocationId=alloc_id, NetworkInterfaceId=eni_id, PrivateIpAddress=ASSIGNED_IP
    )["AssociationId"]
    ctx.on_cleanup(lambda: _gone_ok(lambda: ec2.disassociate_address(AssociationId=assoc_id),
                                    "InvalidAssociationID.NotFound"))
    assert re.fullmatch(r"eipassoc-[0-9a-f]+", assoc_id), f"bad association id shape {assoc_id!r}"
    bound = _wait(
        lambda: ec2.describe_addresses(AllocationIds=[alloc_id])["Addresses"][0],
        lambda a: a.get("AssociationId") == assoc_id,
        what="the control association to be readable",
    )
    got = (bound.get("NetworkInterfaceId"), bound.get("PrivateIpAddress"))
    assert got == (eni_id, ASSIGNED_IP), f"the control binds to the interface's own IP, got {got!r}"


def _refusal(call):
    """The (code, message) the call is refused with; a success raises AssertionError."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded and returned {result!r}")


def _wait(read, done, *, what, timeout_s=120.0):
    """Read until done(value) holds; raise with the last value when the deadline passes."""
    deadline = time.monotonic() + timeout_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {what}; last read {value!r}")
        time.sleep(2.0)


def _gone_ok(call, not_found):
    try:
        call()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != not_found:
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
