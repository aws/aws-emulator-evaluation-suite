"""associate-address-after-its-allocation-was-released-rejected."""
from __future__ import annotations

import ipaddress
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "associate-address-after-its-allocation-was-released-rejected"
GROUP = "elastic-ip"
SERVICES = ["ec2"]


def _shaped(value, pattern: str, what: str) -> str:
    """``value`` when it is a string of the documented id form; otherwise the check fails."""
    assert isinstance(value, str) and re.fullmatch(pattern, value), (
        f"{what} is not of the form {pattern} (a {type(value).__name__} of "
        f"{len(value) if isinstance(value, str) else 0} chars)")
    return value


def _public_v4(value, what: str) -> str:
    """``value`` when it is a public IPv4 address in dotted form; otherwise the check fails."""
    try:
        parsed = ipaddress.ip_address(value)
    except ValueError:
        raise AssertionError(f"{what} is not an IP address") from None
    assert parsed.version == 4 and parsed.is_global and str(parsed) == value, (
        f"{what} is not a public IPv4 address in dotted form (version {parsed.version}, "
        f"global {parsed.is_global})")
    return value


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


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call succeeded: {answer!r}")


def _until(read, done, what: str, budget_s: float = 90.0):
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held; last read {value!r}")
        time.sleep(2)


def _public_ip_of(ec2, eni_id: str):
    eni = ec2.describe_network_interfaces(NetworkInterfaceIds=[eni_id])["NetworkInterfaces"][0]
    return (eni.get("Association") or {}).get("PublicIp")


def _addresses_with(ec2, alloc_id: str) -> list[str]:
    found = ec2.describe_addresses(Filters=[{"Name": "allocation-id", "Values": [alloc_id]}])
    return [a["AllocationId"] for a in found["Addresses"]]


def _delete_igw(ec2, igw_id: str, vpc_id: str) -> None:
    _teardown(lambda: ec2.detach_internet_gateway(InternetGatewayId=igw_id, VpcId=vpc_id),
              "Gateway.NotAttached", "InvalidInternetGatewayID.NotFound")()
    _teardown(lambda: ec2.delete_internet_gateway(InternetGatewayId=igw_id),
              "InvalidInternetGatewayID.NotFound")()


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An allocation that served a network interface and was then released can no longer be
    associated: AssociateAddress names it not found and the interface stays without a public IP.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_ReleaseAddress.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-eiprel-")

    def spec(kind: str) -> list[dict]:
        return [{"ResourceType": kind,
                 "Tags": [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": name}]}]

    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"])
    assert zones, "the region reports no available availability zone"

    vpc_id = ec2.create_vpc(CidrBlock="10.62.0.0/16", TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    _shaped(vpc_id, r"vpc-[0-9a-f]{8,17}", "the new VPC id")

    igw_id = ec2.create_internet_gateway(
        TagSpecifications=spec("internet-gateway"))["InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(lambda: _delete_igw(ec2, igw_id, vpc_id))
    _shaped(igw_id, r"igw-[0-9a-f]{8,17}", "the new internet gateway id")
    ec2.attach_internet_gateway(InternetGatewayId=igw_id, VpcId=vpc_id)

    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.62.1.0/24",
                                  AvailabilityZone=zones[0],
                                  TagSpecifications=spec("subnet"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id),
                             "InvalidSubnetID.NotFound"))
    _shaped(subnet_id, r"subnet-[0-9a-f]{8,17}", "the new subnet id")

    eni_id = ec2.create_network_interface(
        SubnetId=subnet_id, Description="sim2real released allocation",
        TagSpecifications=spec("network-interface"))["NetworkInterface"]["NetworkInterfaceId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_network_interface(NetworkInterfaceId=eni_id),
                             "InvalidNetworkInterfaceID.NotFound"))
    _shaped(eni_id, r"eni-[0-9a-f]{8,17}", "the new network interface id")

    address = ec2.allocate_address(Domain="vpc", TagSpecifications=spec("elastic-ip"))
    alloc_id, public_ip = address["AllocationId"], address["PublicIp"]
    ctx.on_cleanup(_teardown(lambda: ec2.release_address(AllocationId=alloc_id),
                             "InvalidAllocationID.NotFound"))
    _shaped(alloc_id, r"eipalloc-[0-9a-f]{8,17}", "the allocation id")
    _public_v4(public_ip, "the allocated address")

    association_id = ec2.associate_address(AllocationId=alloc_id,
                                           NetworkInterfaceId=eni_id)["AssociationId"]
    ctx.on_cleanup(_teardown(lambda: ec2.disassociate_address(AssociationId=association_id),
                             "InvalidAssociationID.NotFound"))
    _shaped(association_id, r"eipassoc-[0-9a-f]{8,17}", "the association id")
    _until(lambda: _public_ip_of(ec2, eni_id), lambda ip: ip == public_ip,
           f"the interface serving {public_ip}")

    ec2.disassociate_address(AssociationId=association_id)
    _until(lambda: _public_ip_of(ec2, eni_id), lambda ip: ip is None,
           "the interface without a public address after disassociation")

    ec2.release_address(AllocationId=alloc_id)
    _until(lambda: _addresses_with(ec2, alloc_id), lambda ids: ids == [],
           "the released allocation leaving the account's addresses")

    got = _refused(lambda: ec2.associate_address(AllocationId=alloc_id,
                                                 NetworkInterfaceId=eni_id))
    want = ("InvalidAllocationID.NotFound", f"The allocation ID '{alloc_id}' does not exist")
    assert got == want, f"associating the released allocation answered {got!r}, want {want!r}"

    seen = _public_ip_of(ec2, eni_id)
    assert seen is None, f"the refused association left the interface with public IP {seen!r}"

    # A live allocation still associates to the same interface.
    fresh = ec2.allocate_address(Domain="vpc", TagSpecifications=spec("elastic-ip"))
    fresh_id, fresh_ip = fresh["AllocationId"], fresh["PublicIp"]
    ctx.on_cleanup(_teardown(lambda: ec2.release_address(AllocationId=fresh_id),
                             "InvalidAllocationID.NotFound"))
    _shaped(fresh_id, r"eipalloc-[0-9a-f]{8,17}", "the live allocation id")
    _public_v4(fresh_ip, "the live allocation's address")
    assert fresh_id != alloc_id, "the live allocation reused the released allocation's id"
    fresh_assoc = ec2.associate_address(AllocationId=fresh_id,
                                        NetworkInterfaceId=eni_id)["AssociationId"]
    ctx.on_cleanup(_teardown(lambda: ec2.disassociate_address(AssociationId=fresh_assoc),
                             "InvalidAssociationID.NotFound"))
    _shaped(fresh_assoc, r"eipassoc-[0-9a-f]{8,17}", "the live association id")
    _until(lambda: _public_ip_of(ec2, eni_id), lambda ip: ip == fresh_ip,
           f"the interface serving the live allocation {fresh_ip}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
