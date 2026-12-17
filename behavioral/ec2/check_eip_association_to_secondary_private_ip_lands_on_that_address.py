"""eip-association-to-secondary-private-ip-lands-on-that-address."""

from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "eip-association-to-secondary-private-ip-lands-on-that-address"
GROUP = "elastic-ip"
SERVICES = ["ec2"]

PRIMARY_IP = "10.72.1.10"
SECONDARY_IP = "10.72.1.11"


@tags(
    "axis:happy-path",
    "cap:c1",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """AssociateAddress with a secondary PrivateIpAddress returns an associationId bound to it.

    Both DescribeAddresses and the interface's secondary IP carry that association; the primary has none.
    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_AssociateAddress.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-eipsec-")
    eni_id = _network(ctx, ec2, name, "10.72.0.0/16", "10.72.1.0/24", [PRIMARY_IP, SECONDARY_IP])

    allocation = ec2.allocate_address(
        Domain="vpc",
        TagSpecifications=[{"ResourceType": "elastic-ip", "Tags": _tag_list(name)}],
    )
    alloc_id, public_ip = allocation["AllocationId"], allocation["PublicIp"]
    ctx.on_cleanup(lambda: _gone_ok(lambda: ec2.release_address(AllocationId=alloc_id),
                                    "InvalidAllocationID.NotFound"))
    assert re.fullmatch(r"eipalloc-[0-9a-f]+", alloc_id), f"bad allocation id shape {alloc_id!r}"

    assoc_id = ec2.associate_address(
        AllocationId=alloc_id, NetworkInterfaceId=eni_id, PrivateIpAddress=SECONDARY_IP
    )["AssociationId"]
    ctx.on_cleanup(lambda: _gone_ok(lambda: ec2.disassociate_address(AssociationId=assoc_id),
                                    "InvalidAssociationID.NotFound"))
    assert re.fullmatch(r"eipassoc-[0-9a-f]+", assoc_id), f"bad association id shape {assoc_id!r}"

    address = _wait(
        lambda: ec2.describe_addresses(AllocationIds=[alloc_id])["Addresses"][0],
        lambda a: a.get("AssociationId") == assoc_id,
        what="DescribeAddresses to show the association",
    )
    got = {k: address.get(k) for k in ("NetworkInterfaceId", "PrivateIpAddress", "PublicIp",
                                        "NetworkInterfaceOwnerId")}
    want = {"NetworkInterfaceId": eni_id, "PrivateIpAddress": SECONDARY_IP, "PublicIp": public_ip,
            "NetworkInterfaceOwnerId": ctx.account}
    assert got == want, f"DescribeAddresses: expected {want!r}, got {got!r}"

    by_ip = _wait(
        lambda: _private_ips(ec2, eni_id),
        lambda ips: (ips.get(SECONDARY_IP) or {}).get("AssociationId") == assoc_id,
        what="the interface's secondary IP to carry the association",
    )
    secondary = by_ip[SECONDARY_IP]
    assert (secondary.get("PublicIp"), secondary.get("AllocationId")) == (public_ip, alloc_id), (
        f"the secondary IP's association must name the address, got {secondary!r}"
    )
    assert by_ip[PRIMARY_IP] is None, (
        f"the primary IP must carry no association, got {by_ip[PRIMARY_IP]!r}"
    )

    ec2.disassociate_address(AssociationId=assoc_id)
    after = _wait(
        lambda: (ec2.describe_addresses(AllocationIds=[alloc_id])["Addresses"][0],
                 _private_ips(ec2, eni_id)),
        lambda pair: "AssociationId" not in pair[0] and pair[1][SECONDARY_IP] is None,
        what="the association to clear",
    )
    assert after[0]["PublicIp"] == public_ip and "NetworkInterfaceId" not in after[0], (
        f"after DisassociateAddress the address stays allocated and unbound, got {after[0]!r}"
    )


def _tag_list(name):
    return [{"Key": "sim2real", "Value": "1"}, {"Key": "Name", "Value": name}]


def _network(ctx, ec2, name, vpc_cidr, subnet_cidr, ips):
    """A VPC with an attached internet gateway and one interface holding ips (primary first)."""
    spec = lambda kind: [{"ResourceType": kind, "Tags": _tag_list(name)}]  # noqa: E731
    vpc_id = ec2.create_vpc(CidrBlock=vpc_cidr, TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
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

    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"])
    assert zones, "the region lists no available availability zone"
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock=subnet_cidr, AvailabilityZone=zones[0],
        TagSpecifications=spec("subnet"),
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _gone_ok(lambda: ec2.delete_subnet(SubnetId=subnet_id),
                                    "InvalidSubnetID.NotFound"))

    eni_id = ec2.create_network_interface(
        SubnetId=subnet_id,
        PrivateIpAddresses=[{"PrivateIpAddress": ip, "Primary": i == 0} for i, ip in enumerate(ips)],
        TagSpecifications=spec("network-interface"),
    )["NetworkInterface"]["NetworkInterfaceId"]
    ctx.on_cleanup(lambda: _gone_ok(lambda: ec2.delete_network_interface(NetworkInterfaceId=eni_id),
                                    "InvalidNetworkInterfaceID.NotFound"))
    assert re.fullmatch(r"eni-[0-9a-f]+", eni_id), f"bad interface id shape {eni_id!r}"
    return eni_id


def _private_ips(ec2, eni_id):
    """Map each private IP of the interface to its association (None when unassociated)."""
    eni = ec2.describe_network_interfaces(NetworkInterfaceIds=[eni_id])["NetworkInterfaces"][0]
    return {p["PrivateIpAddress"]: p.get("Association") for p in eni["PrivateIpAddresses"]}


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
