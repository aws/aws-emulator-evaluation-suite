"""associate-address-without-an-attached-internet-gateway-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "associate-address-without-an-attached-internet-gateway-rejected"
GROUP = "elastic-ip"
SERVICES = ["ec2"]


def _undo(fn, *gone_codes):
    """A cleanup calling ``fn``; only the resource's own not-found codes count as already gone."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _refusal(fn):
    """(code, message) of the error ``fn`` raises; a call that succeeds raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _labels(kind, name):
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": name},
                                            {"Key": "Name", "Value": name}]}]


def _first_zone(ec2):
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"])
    assert zones, "the region lists no available availability zone"
    return zones[0]


def _address(ec2, alloc):
    rows = ec2.describe_addresses(AllocationIds=[alloc])["Addresses"]
    assert len(rows) == 1, f"DescribeAddresses returned {len(rows)} rows for one allocation"
    return rows[0]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AssociateAddress to an interface whose VPC has no internet gateway attached fails with
    Gateway.NotAttached and binds nothing; once the gateway is attached the same call succeeds.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/errors-overview.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-eipnoigw-")

    vpc = ec2.create_vpc(CidrBlock="10.78.0.0/16", TagSpecifications=_labels("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    igw = ec2.create_internet_gateway(
        TagSpecifications=_labels("internet-gateway", name))["InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_internet_gateway(InternetGatewayId=igw),
                         "InvalidInternetGatewayID.NotFound"))
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.78.1.0/24", AvailabilityZone=_first_zone(ec2),
                               TagSpecifications=_labels("subnet", name))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_subnet(SubnetId=subnet), "InvalidSubnetID.NotFound"))
    eni = ec2.create_network_interface(
        SubnetId=subnet, Description=name,
        TagSpecifications=_labels("network-interface", name))["NetworkInterface"]["NetworkInterfaceId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_network_interface(NetworkInterfaceId=eni),
                         "InvalidNetworkInterfaceID.NotFound"))
    alloc = ec2.allocate_address(Domain="vpc", TagSpecifications=_labels("elastic-ip", name))
    alloc_id, public_ip = alloc["AllocationId"], alloc["PublicIp"]
    ctx.on_cleanup(_undo(lambda: ec2.release_address(AllocationId=alloc_id), "InvalidAllocationID.NotFound"))
    assert eni.startswith("eni-"), f"CreateNetworkInterface returned an id of shape {eni[:4]!r}, expected eni-<hex>"
    assert alloc_id.startswith("eipalloc-"), (
        f"AllocateAddress returned an AllocationId of shape {alloc_id[:9]!r}, expected eipalloc-<hex>")

    code, message = _refusal(lambda: ec2.associate_address(AllocationId=alloc_id, NetworkInterfaceId=eni))
    assert code == "Gateway.NotAttached", f"associating without an attached gateway answered {code!r}"
    assert message == f"Network {vpc} is not attached to any internet gateway", (
        f"the Gateway.NotAttached message was {message!r}")
    row = _address(ec2, alloc_id)
    assert "AssociationId" not in row and "NetworkInterfaceId" not in row, (
        f"the refused association left the address bound: keys {sorted(row)!r}")
    nic = ec2.describe_network_interfaces(NetworkInterfaceIds=[eni])["NetworkInterfaces"][0]
    assert "Association" not in nic, f"the refused association left the interface with {nic['Association']!r}"

    ec2.attach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)
    ctx.on_cleanup(_undo(lambda: ec2.detach_internet_gateway(InternetGatewayId=igw, VpcId=vpc),
                         "Gateway.NotAttached", "InvalidInternetGatewayID.NotFound"))
    assoc = ec2.associate_address(AllocationId=alloc_id, NetworkInterfaceId=eni)["AssociationId"]
    ctx.on_cleanup(_undo(lambda: ec2.disassociate_address(AssociationId=assoc), "InvalidAssociationID.NotFound"))
    assert assoc.startswith("eipassoc-"), f"AssociationId has shape {assoc[:9]!r}, expected eipassoc-<hex>"

    deadline = time.monotonic() + 60
    while True:
        nic = ec2.describe_network_interfaces(NetworkInterfaceIds=[eni])["NetworkInterfaces"][0]
        if nic.get("Association") or time.monotonic() > deadline:
            break
        time.sleep(2)
    bound = nic.get("Association") or {}
    assert bound.get("PublicIp") == public_ip, (
        f"after attaching the gateway the interface carries public ip {bound.get('PublicIp')!r}, "
        f"expected the allocated {public_ip!r}")
    row = _address(ec2, alloc_id)
    assert (row.get("AssociationId"), row.get("NetworkInterfaceId")) == (assoc, eni), (
        f"the address reads association match {row.get('AssociationId') == assoc!r}, "
        f"interface match {row.get('NetworkInterfaceId') == eni!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
