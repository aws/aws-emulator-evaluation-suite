"""deleting-a-network-interface-releases-its-elastic-ip."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleting-a-network-interface-releases-its-elastic-ip"
GROUP = "consistency"
SERVICES = ['ec2']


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


def _tag_spec(rtype: str, name: str) -> list[dict]:
    return [{"ResourceType": rtype, "Tags": [{"Key": "Name", "Value": name}]}]


def _zone(ec2) -> str:
    zones = ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"]
    return sorted(z["ZoneName"] for z in zones)[0]


def _poll(probe, predicate, *, what: str, budget_s: float = 240.0, interval_s: float = 2.0):
    deadline = time.monotonic() + budget_s
    while True:
        value = probe()
        if predicate(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not met within {budget_s}s; last value {value!r}")
        time.sleep(interval_s)


def _network(ctx, ec2, name: str, cidr: str, **vpc_kwargs) -> tuple[str, str, str]:
    """A VPC with one subnet in the first zone: (vpc_id, subnet_id, zone)."""
    zone = _zone(ec2)
    vpc_id = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=_tag_spec("vpc", name),
                            **vpc_kwargs)["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock=cidr, AvailabilityZone=zone,
                                  TagSpecifications=_tag_spec("subnet", name))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id),
                             "InvalidSubnetID.NotFound"))
    return vpc_id, subnet_id, zone


@tags('axis:happy-path', 'cap:c1', 'concern:representation', 'plane:control')
def run(ctx) -> None:
    """Deleting a detached network interface that holds an Elastic IP releases the address from it: the
    address keeps its allocation but carries no association, interface or private IP."""
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-enieip-")
    vpc_id, subnet_id, _ = _network(ctx, ec2, name, "10.207.0.0/24")
    igw = ec2.create_internet_gateway(TagSpecifications=_tag_spec("internet-gateway", name))["InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_internet_gateway(InternetGatewayId=igw), "InvalidInternetGatewayID.NotFound"))
    ec2.attach_internet_gateway(InternetGatewayId=igw, VpcId=vpc_id)
    ctx.on_cleanup(_teardown(lambda: ec2.detach_internet_gateway(InternetGatewayId=igw, VpcId=vpc_id),
                             "Gateway.NotAttached", "InvalidInternetGatewayID.NotFound"))
    alloc = ec2.allocate_address(Domain="vpc", TagSpecifications=_tag_spec("elastic-ip", name))["AllocationId"]
    ctx.on_cleanup(_teardown(lambda: ec2.release_address(AllocationId=alloc), "InvalidAllocationID.NotFound"))
    eni = ec2.create_network_interface(SubnetId=subnet_id, TagSpecifications=_tag_spec("network-interface", name))["NetworkInterface"]["NetworkInterfaceId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_network_interface(NetworkInterfaceId=eni), "InvalidNetworkInterfaceID.NotFound"))
    ec2.associate_address(AllocationId=alloc, NetworkInterfaceId=eni)
    ec2.delete_network_interface(NetworkInterfaceId=eni)
    addr = _poll(lambda: ec2.describe_addresses(AllocationIds=[alloc])["Addresses"][0],
                 lambda a: "NetworkInterfaceId" not in a, what=f"{alloc} released from {eni}", budget_s=30)
    assert "AssociationId" not in addr and "PrivateIpAddress" not in addr, (
        f"address after its interface was deleted: {addr!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
