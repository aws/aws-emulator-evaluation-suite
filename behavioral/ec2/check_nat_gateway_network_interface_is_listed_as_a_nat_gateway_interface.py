"""nat-gateway-network-interface-is-listed-as-a-nat-gateway-interface."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "nat-gateway-network-interface-is-listed-as-a-nat-gateway-interface"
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
    """The network interface an available NAT gateway reports is listed by DescribeNetworkInterfaces in
    the gateway's subnet, as a requester-managed nat_gateway interface holding the gateway's private IP."""
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-natnic-")
    vpc_id, subnet_id, _ = _network(ctx, ec2, name, "10.203.0.0/24")
    igw = ec2.create_internet_gateway(TagSpecifications=_tag_spec("internet-gateway", name))["InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_internet_gateway(InternetGatewayId=igw), "InvalidInternetGatewayID.NotFound"))
    ec2.attach_internet_gateway(InternetGatewayId=igw, VpcId=vpc_id)
    ctx.on_cleanup(_teardown(lambda: ec2.detach_internet_gateway(InternetGatewayId=igw, VpcId=vpc_id),
                             "Gateway.NotAttached", "InvalidInternetGatewayID.NotFound"))
    alloc = ec2.allocate_address(Domain="vpc", TagSpecifications=_tag_spec("elastic-ip", name))["AllocationId"]
    ctx.on_cleanup(_teardown(lambda: ec2.release_address(AllocationId=alloc), "InvalidAllocationID.NotFound"))
    nat = ec2.create_nat_gateway(SubnetId=subnet_id, AllocationId=alloc,
                                 TagSpecifications=_tag_spec("natgateway", name))["NatGateway"]["NatGatewayId"]

    def _delete_nat():
        ec2.delete_nat_gateway(NatGatewayId=nat)
        _poll(lambda: ec2.describe_nat_gateways(NatGatewayIds=[nat])["NatGateways"][0]["State"],
              lambda s: s == "deleted", what=f"{nat} deleted", budget_s=600)
    ctx.on_cleanup(_teardown(_delete_nat, "NatGatewayNotFound"))
    gw = _poll(lambda: ec2.describe_nat_gateways(NatGatewayIds=[nat])["NatGateways"][0],
               lambda g: g["State"] in ("available", "failed"), what=f"{nat} settled", budget_s=600)
    assert gw["State"] == "available", f"NAT gateway settled {gw['State']!r}: {gw.get('FailureMessage')!r}"
    addr = gw["NatGatewayAddresses"][0]
    pages = ec2.get_paginator("describe_network_interfaces").paginate(
        Filters=[{"Name": "subnet-id", "Values": [subnet_id]}])
    listed = {e["NetworkInterfaceId"]: e for p in pages for e in p["NetworkInterfaces"]}
    assert addr["NetworkInterfaceId"] in listed, (
        f"NAT gateway interface {addr['NetworkInterfaceId']!r} is not among the subnet's interfaces {sorted(listed)!r}")
    eni = listed[addr["NetworkInterfaceId"]]
    got = (eni.get("InterfaceType"), eni.get("RequesterManaged"), eni.get("PrivateIpAddress"))
    assert got == ("nat_gateway", True, addr["PrivateIp"]), (
        f"NAT interface (InterfaceType, RequesterManaged, PrivateIpAddress) is {got!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
