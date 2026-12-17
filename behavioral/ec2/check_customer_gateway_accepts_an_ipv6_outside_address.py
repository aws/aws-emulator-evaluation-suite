"""customer-gateway-accepts-an-ipv6-outside-address."""
from __future__ import annotations

import ipaddress
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "customer-gateway-accepts-an-ipv6-outside-address"
GROUP = "customer-gateway"
SERVICES = ["ec2"]

_DOC_RANGE_ADDRESS = "2001:db8::10"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on anything but the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the request to be refused, but it succeeded: {result!r}")


def _ipv6_block(ec2, vpc_id: str, budget_s: float = 90.0) -> str:
    """The VPC's Amazon-provided IPv6 CIDR once its association reads associated."""
    deadline = time.monotonic() + budget_s
    while True:
        vpc = ec2.describe_vpcs(VpcIds=[vpc_id])["Vpcs"][0]
        for assoc in vpc.get("Ipv6CidrBlockAssociationSet", []):
            if assoc["Ipv6CidrBlockState"]["State"] == "associated":
                return assoc["Ipv6CidrBlock"]
        if time.monotonic() > deadline:
            raise AssertionError(f"the VPC's IPv6 block never associated: {vpc!r}")
        time.sleep(2)


@tags(
    "axis:happy-path",
    "cap:c1",
    "concern:negative-classes",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """A customer gateway accepts a public IPv6 address as its outside IP and reads it back,
    while an address in the IPv6 documentation range is refused and creates no gateway.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_CreateCustomerGateway.html
    """
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-cgw-v6-")

    vpc_id = ec2.create_vpc(
        CidrBlock="10.62.0.0/16",
        AmazonProvidedIpv6CidrBlock=True,
        TagSpecifications=[{"ResourceType": "vpc", "Tags": [{"Key": "sim2real", "Value": label}]}],
    )["Vpc"]["VpcId"]
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), f"CreateVpc returned a malformed id {vpc_id!r}"
    ctx.on_cleanup(
        _teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound")
    )
    block = ipaddress.IPv6Network(_ipv6_block(ec2, vpc_id))
    # An address inside this VPC's own Amazon-provided block: public, and held by the check.
    outside = str(block.network_address + 0x21)

    refused_label = f"{label}-refused"
    refused = _refusal(
        lambda: ec2.create_customer_gateway(
            Type="ipsec.1",
            BgpAsn=65030,
            IpAddress=_DOC_RANGE_ADDRESS,
            TagSpecifications=[
                {"ResourceType": "customer-gateway",
                 "Tags": [{"Key": "sim2real", "Value": refused_label}]}
            ],
        )
    )
    assert refused == (
        "InvalidParameterValue",
        f"Value ({_DOC_RANGE_ADDRESS}) for parameter ipAddress is invalid.",
    ), f"a documentation-range IPv6 outside address was refused with {refused!r}"
    leaked = ec2.describe_customer_gateways(
        Filters=[{"Name": "tag:sim2real", "Values": [refused_label]}]
    )["CustomerGateways"]
    assert leaked == [], f"the refused request still created gateways: {leaked!r}"

    gw = ec2.create_customer_gateway(
        Type="ipsec.1",
        BgpAsn=65030,
        IpAddress=outside,
        TagSpecifications=[
            {"ResourceType": "customer-gateway", "Tags": [{"Key": "sim2real", "Value": label}]}
        ],
    )["CustomerGateway"]
    gw_id = gw["CustomerGatewayId"]
    assert re.fullmatch(r"cgw-[0-9a-f]{8,17}", gw_id), (
        f"CreateCustomerGateway returned a malformed id {gw_id!r}"
    )
    ctx.on_cleanup(
        _teardown(
            lambda: ec2.delete_customer_gateway(CustomerGatewayId=gw_id),
            "InvalidCustomerGatewayID.NotFound",
        )
    )

    read = ec2.describe_customer_gateways(CustomerGatewayIds=[gw_id])["CustomerGateways"]
    assert len(read) == 1, f"describing the IPv6 gateway by id returned {len(read)} entries"
    got = read[0]
    assert got["State"] == "available", f"the IPv6 gateway reads state {got['State']!r}"
    assert ipaddress.ip_address(got["IpAddress"]) == ipaddress.ip_address(outside), (
        f"the gateway's IpAddress reads {got['IpAddress']!r}, not the address it was created with"
    )
    assert ipaddress.ip_address(got["IpAddress"]) in block, (
        "the gateway's IpAddress left the VPC block it was taken from"
    )
    assert got["BgpAsn"] == "65030", f"the IPv6 gateway's BgpAsn reads {got['BgpAsn']!r}"

    by_address = ec2.describe_customer_gateways(
        Filters=[{"Name": "ip-address", "Values": [got["IpAddress"]]}]
    )["CustomerGateways"]
    assert [g["CustomerGatewayId"] for g in by_address] == [gw_id], (
        f"the ip-address filter on the gateway's IPv6 address matched {len(by_address)} gateway(s)"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
