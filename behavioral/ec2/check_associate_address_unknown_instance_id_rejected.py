"""associate-address-unknown-instance-id-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "associate-address-unknown-instance-id-rejected"
GROUP = "elastic-ip"
SERVICES = ["ec2"]

# Well-formed but never issued to this account, so the lookup has nothing to find.
_ABSENT_INSTANCE = "i-0fedcba9876543210"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found`` codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _tag_spec(resource_type: str, name: str) -> list[dict]:
    return [{
        "ResourceType": resource_type,
        "Tags": [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": CHECK}],
    }]


def _zone(ec2) -> str:
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[
                {"Name": "state", "Values": ["available"]},
                {"Name": "zone-type", "Values": ["availability-zone"]},
            ]
        )["AvailabilityZones"]
    )
    assert zones, "the region reports no available availability zone"
    return zones[0]


def _address(ec2, allocation_id: str) -> dict:
    found = ec2.describe_addresses(AllocationIds=[allocation_id])["Addresses"]
    assert len(found) == 1, f"DescribeAddresses returned {len(found)} entries for one allocation"
    return found[0]


def _wait_address(ec2, allocation_id: str, eni_id: str, budget_s: float = 60.0) -> dict:
    """Poll until the address reports the network interface it was associated with."""
    deadline = time.monotonic() + budget_s
    while True:
        addr = _address(ec2, allocation_id)
        if addr.get("NetworkInterfaceId") == eni_id:
            return addr
        if time.monotonic() > deadline:
            raise AssertionError(
                f"address never reported interface association; last read {addr!r}"
            )
        time.sleep(2)


def _release(ec2, allocation_id: str) -> None:
    """Release the address, waiting out a disassociation that has not settled yet."""
    delay = 1.0
    for attempt in range(8):
        try:
            ec2.release_address(AllocationId=allocation_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidAllocationID.NotFound":
                return
            if code != "InvalidIPAddress.InUse" or attempt == 7:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 10.0)


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """AssociateAddress naming an instance that does not exist is refused, the address stays
    unassociated, and the same address then associates with a real network interface.
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-eipnf-")

    vpc_id = ec2.create_vpc(
        CidrBlock="10.42.0.0/16", TagSpecifications=_tag_spec("vpc", name)
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))

    igw_id = ec2.create_internet_gateway(
        TagSpecifications=_tag_spec("internet-gateway", name)
    )["InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(
        _teardown(
            lambda: ec2.delete_internet_gateway(InternetGatewayId=igw_id),
            "InvalidInternetGatewayID.NotFound",
        )
    )
    ec2.attach_internet_gateway(InternetGatewayId=igw_id, VpcId=vpc_id)
    ctx.on_cleanup(
        _teardown(
            lambda: ec2.detach_internet_gateway(InternetGatewayId=igw_id, VpcId=vpc_id),
            "InvalidInternetGatewayID.NotFound",
        )
    )

    subnet_id = ec2.create_subnet(
        VpcId=vpc_id,
        CidrBlock="10.42.1.0/24",
        AvailabilityZone=_zone(ec2),
        TagSpecifications=_tag_spec("subnet", name),
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(
        _teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound")
    )

    eni_id = ec2.create_network_interface(
        SubnetId=subnet_id,
        Description=name,
        TagSpecifications=_tag_spec("network-interface", name),
    )["NetworkInterface"]["NetworkInterfaceId"]
    ctx.on_cleanup(
        _teardown(
            lambda: ec2.delete_network_interface(NetworkInterfaceId=eni_id),
            "InvalidNetworkInterfaceID.NotFound",
        )
    )

    alloc = ec2.allocate_address(Domain="vpc", TagSpecifications=_tag_spec("elastic-ip", name))
    allocation_id = alloc["AllocationId"]
    public_ip = alloc["PublicIp"]
    ctx.on_cleanup(lambda: _release(ec2, allocation_id))

    code, message = _refusal(
        lambda: ec2.associate_address(AllocationId=allocation_id, InstanceId=_ABSENT_INSTANCE)
    )
    assert code == "InvalidInstanceID.NotFound", (
        f"associating with an instance that does not exist gave code {code!r}"
    )
    assert message == f"The instance ID '{_ABSENT_INSTANCE}' does not exist", (
        f"associating with an instance that does not exist gave message {message!r}"
    )

    before = _address(ec2, allocation_id)
    assert "AssociationId" not in before and "InstanceId" not in before, (
        f"the refused association left the address associated: {before!r}"
    )

    association_id = ec2.associate_address(
        AllocationId=allocation_id, NetworkInterfaceId=eni_id
    )["AssociationId"]
    ctx.on_cleanup(
        _teardown(
            lambda: ec2.disassociate_address(AssociationId=association_id),
            "InvalidAssociationID.NotFound",
        )
    )
    assert association_id.startswith("eipassoc-"), (
        f"AssociateAddress returned an AssociationId of unexpected shape: {association_id!r}"
    )

    after = _wait_address(ec2, allocation_id, eni_id)
    assert after.get("AssociationId") == association_id, (
        f"DescribeAddresses reports AssociationId {after.get('AssociationId')!r}, "
        f"not the one AssociateAddress returned"
    )
    eni = ec2.describe_network_interfaces(NetworkInterfaceIds=[eni_id])["NetworkInterfaces"][0]
    assert eni.get("Association", {}).get("PublicIp") == public_ip, (
        f"the interface reports public address {eni.get('Association', {}).get('PublicIp')!r}, "
        f"expected the allocated address {public_ip!r}"
    )

    code2, message2 = _refusal(
        lambda: ec2.associate_address(AllocationId=allocation_id, InstanceId=_ABSENT_INSTANCE)
    )
    assert code2 == "InvalidInstanceID.NotFound", (
        f"re-associating an associated address with an absent instance gave code {code2!r}"
    )
    assert message2 == f"The instance ID '{_ABSENT_INSTANCE}' does not exist", (
        f"re-associating an associated address with an absent instance gave {message2!r}"
    )
    kept = _address(ec2, allocation_id)
    assert kept.get("NetworkInterfaceId") == eni_id and kept.get("AssociationId") == association_id, (
        f"the refused re-association moved the address off its interface: {kept!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
