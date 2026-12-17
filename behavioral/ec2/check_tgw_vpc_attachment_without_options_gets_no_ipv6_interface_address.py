"""tgw-vpc-attachment-without-options-gets-no-ipv6-interface-address."""
from __future__ import annotations

import ipaddress
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tgw-vpc-attachment-without-options-gets-no-ipv6-interface-address"
GROUP = "transit-gateway"
SERVICES = ["ec2"]

_TAG = {"Key": "sim2real", "Value": CHECK}


def _tagspec(kind: str, name: str) -> list:
    return [{"ResourceType": kind, "Tags": [_TAG, {"Key": "Name", "Value": name}]}]


def _wait_for(read, done, *, what: str, budget_s: float, step_s: float = 2.0):
    """Read until ``done(value)``; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(step_s)


def _budget(ctx, want: float) -> float:
    left = ctx.time_left()
    return want if left is None else max(5.0, min(want, left - 120.0))


def _ipv6_network(ctx, ec2, name: str, cidr: str, zone: str):
    """A VPC with an Amazon-provided IPv6 block and one dual-stack subnet in ``zone``."""
    vpc = ec2.create_vpc(
        CidrBlock=cidr, AmazonProvidedIpv6CidrBlock=True, TagSpecifications=_tagspec("vpc", name)
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda v=vpc: _drop_vpc(ec2, v))
    assert vpc.startswith("vpc-"), f"CreateVpc returned id {vpc!r}"

    def v6_block():
        assocs = ec2.describe_vpcs(VpcIds=[vpc])["Vpcs"][0].get("Ipv6CidrBlockAssociationSet", [])
        return [a for a in assocs if a["Ipv6CidrBlockState"]["State"] == "associated"]

    block = _wait_for(v6_block, bool, what=f"an associated IPv6 block on {vpc}", budget_s=120.0)
    vpc_v6 = ipaddress.ip_network(block[0]["Ipv6CidrBlock"])
    subnet_v6 = str(next(vpc_v6.subnets(new_prefix=64)))
    v4 = ipaddress.ip_network(cidr)
    subnet = ec2.create_subnet(
        VpcId=vpc,
        CidrBlock=str(next(v4.subnets(new_prefix=24))),
        Ipv6CidrBlock=subnet_v6,
        AvailabilityZone=zone,
        TagSpecifications=_tagspec("subnet", name),
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda s=subnet: _drop_subnet(ec2, s))
    assert subnet.startswith("subnet-"), f"CreateSubnet returned id {subnet!r}"
    return vpc, subnet, ipaddress.ip_network(subnet_v6)


def _drop_vpc(ec2, vpc: str) -> None:
    try:
        ec2.delete_vpc(VpcId=vpc)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidVpcID.NotFound":
            raise


def _drop_subnet(ec2, subnet: str) -> None:
    """Delete the subnet, waiting out an attachment interface that is still being released."""
    pause = 2.0
    for attempt in range(10):
        try:
            ec2.delete_subnet(SubnetId=subnet)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidSubnetID.NotFound":
                return
            if code != "DependencyViolation" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _attachment_state(ec2, att: str) -> str:
    try:
        found = ec2.describe_transit_gateway_vpc_attachments(TransitGatewayAttachmentIds=[att])[
            "TransitGatewayVpcAttachments"
        ]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidTransitGatewayAttachmentID.NotFound":
            raise
        return "deleted"
    return found[0]["State"] if found else "deleted"


def _drop_attachments(ec2, atts: list) -> None:
    """Delete every attachment first, then wait for each to be gone."""
    for att in atts:
        try:
            ec2.delete_transit_gateway_vpc_attachment(TransitGatewayAttachmentId=att)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidTransitGatewayAttachmentID.NotFound":
                raise
    for att in atts:
        _wait_for(lambda a=att: _attachment_state(ec2, a), lambda s: s == "deleted",
                  what=f"{att} deleted", budget_s=480.0, step_s=2.0)


def _tgw_state(ec2, tgw: str) -> str:
    try:
        found = ec2.describe_transit_gateways(TransitGatewayIds=[tgw])["TransitGateways"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidTransitGatewayID.NotFound":
            raise
        return "deleted"
    return found[0]["State"] if found else "deleted"


def _drop_tgw(ec2, tgw: str) -> None:
    try:
        ec2.delete_transit_gateway(TransitGatewayId=tgw)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidTransitGatewayID.NotFound":
            raise
        return
    _wait_for(lambda: _tgw_state(ec2, tgw), lambda s: s == "deleted",
              what=f"{tgw} deleted", budget_s=300.0)


def _tgw_interfaces(ec2, subnet: str) -> list:
    pages = ec2.get_paginator("describe_network_interfaces").paginate(
        Filters=[{"Name": "subnet-id", "Values": [subnet]}]
    )
    return [
        eni for page in pages for eni in page["NetworkInterfaces"]
        if eni["InterfaceType"] == "transit_gateway"
    ]


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A VPC attachment created without Options reports Ipv6Support disable and its transit gateway
    interface gets no IPv6 address, while a twin created with enable gets one from its subnet.

    Reference: https://docs.aws.amazon.com/vpc/latest/tgw/tgw-vpc-attachments.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-tgw6-")

    tgw = ec2.create_transit_gateway(
        Description=name, TagSpecifications=_tagspec("transit-gateway", name)
    )["TransitGateway"]["TransitGatewayId"]
    ctx.on_cleanup(lambda: _drop_tgw(ec2, tgw))
    assert tgw.startswith("tgw-"), f"CreateTransitGateway returned id {tgw!r}"

    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]},
                     {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
    )
    assert zones, "the Region reports no available Availability Zone"
    plain_vpc, plain_subnet, _ = _ipv6_network(ctx, ec2, name + "-a", "10.61.0.0/16", zones[0])
    v6_vpc, v6_subnet, v6_range = _ipv6_network(ctx, ec2, name + "-b", "10.62.0.0/16", zones[0])

    _wait_for(lambda: _tgw_state(ec2, tgw), lambda s: s == "available",
              what=f"{tgw} available", budget_s=_budget(ctx, 600.0))

    created: list = []
    ctx.on_cleanup(lambda: _drop_attachments(ec2, list(created)), holds_earlier=True)
    plain = ec2.create_transit_gateway_vpc_attachment(
        TransitGatewayId=tgw, VpcId=plain_vpc, SubnetIds=[plain_subnet],
        TagSpecifications=_tagspec("transit-gateway-attachment", name + "-a"),
    )["TransitGatewayVpcAttachment"]
    created.append(plain["TransitGatewayAttachmentId"])
    enabled = ec2.create_transit_gateway_vpc_attachment(
        TransitGatewayId=tgw, VpcId=v6_vpc, SubnetIds=[v6_subnet],
        Options={"Ipv6Support": "enable"},
        TagSpecifications=_tagspec("transit-gateway-attachment", name + "-b"),
    )["TransitGatewayVpcAttachment"]
    created.append(enabled["TransitGatewayAttachmentId"])

    plain_id, enabled_id = created
    assert plain_id.startswith("tgw-attach-"), f"attachment id {plain_id!r}"
    assert enabled_id.startswith("tgw-attach-"), f"attachment id {enabled_id!r}"
    assert plain["Options"]["Ipv6Support"] == "disable", (
        f"an attachment created without Options answered Options {plain['Options']!r}"
    )
    assert enabled["Options"]["Ipv6Support"] == "enable", (
        f"an attachment created with Ipv6Support enable answered Options {enabled['Options']!r}"
    )

    for att in created:
        state = _wait_for(lambda a=att: _attachment_state(ec2, a),
                          lambda s: s in ("available", "failed"),
                          what=f"{att} settled", budget_s=_budget(ctx, 600.0))
        assert state == "available", f"attachment {att} ended {state!r}, expected 'available'"

    described = {
        a["TransitGatewayAttachmentId"]: a["Options"]["Ipv6Support"]
        for a in ec2.describe_transit_gateway_vpc_attachments(TransitGatewayAttachmentIds=created)[
            "TransitGatewayVpcAttachments"
        ]
    }
    assert described == {plain_id: "disable", enabled_id: "enable"}, (
        f"DescribeTransitGatewayVpcAttachments Ipv6Support by attachment: {described!r}"
    )

    # The enable twin's interface is read until it holds its IPv6 address, so the plain twin's
    # interface, read only after that, shows a settled absence rather than a lagging one.
    v6_enis = _wait_for(
        lambda: _tgw_interfaces(ec2, v6_subnet),
        lambda e: len(e) == 1 and bool(e[0].get("Ipv6Addresses")),
        what=f"one transit gateway interface with an IPv6 address in {v6_subnet}",
        budget_s=_budget(ctx, 180.0),
    )
    enabled_v6 = [a["Ipv6Address"] for a in v6_enis[0]["Ipv6Addresses"]]
    assert len(enabled_v6) == 1, (
        f"the interface of the Ipv6Support enable attachment holds IPv6 addresses {enabled_v6!r}"
    )
    assert ipaddress.ip_address(enabled_v6[0]) in v6_range, (
        f"IPv6 address {enabled_v6[0]!r} is outside the subnet's block {str(v6_range)!r}"
    )
    plain_enis = _wait_for(lambda: _tgw_interfaces(ec2, plain_subnet), lambda e: len(e) == 1,
                           what=f"one transit gateway interface in {plain_subnet}", budget_s=120.0)
    plain_v6 = [a["Ipv6Address"] for a in plain_enis[0].get("Ipv6Addresses", [])]
    assert plain_v6 == [], (
        f"the interface of the attachment created without Options holds IPv6 addresses {plain_v6!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
