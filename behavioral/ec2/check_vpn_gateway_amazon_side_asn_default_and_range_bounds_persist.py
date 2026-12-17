"""vpn-gateway-amazon-side-asn-default-and-range-bounds-persist."""

from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vpn-gateway-amazon-side-asn-default-and-range-bounds-persist"
GROUP = "vpn-gateway"
SERVICES = ["ec2"]

DEFAULT_ASN = 64512
# (label, AmazonSideAsn sent or None to omit it, ASN the gateway must carry)
CASES = (
    ("omitted", None, DEFAULT_ASN),
    ("16-bit bottom", 64512, 64512),
    ("16-bit top", 65534, 65534),
    ("32-bit bottom", 4200000000, 4200000000),
    ("32-bit top", 4294967294, 4294967294),
)


@tags(
    "axis:happy-path",
    "cap:c1",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """A gateway created without AmazonSideAsn gets 64512; each end of both private ranges is kept as sent.

    Each gateway, one at a time, is found through the amazon-side-asn filter, keeps its ASN while
    attached to a VPC, and is detached and deleted before the next is created.
    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_CreateVpnGateway.html
    """
    ec2 = ctx.client("ec2")
    marker = ctx.unique_name("sim2real-vgwbounds-")
    tag_list = [{"Key": "sim2real", "Value": "1"}, {"Key": "sim2real-marker", "Value": marker}]

    vpc_id = ec2.create_vpc(
        CidrBlock="10.83.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": tag_list}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _ignore_missing(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]+", vpc_id), f"CreateVpc returned a malformed id: {vpc_id!r}"

    for label, sent, want_asn in CASES:
        request = {
            "Type": "ipsec.1",
            "TagSpecifications": [{"ResourceType": "vpn-gateway", "Tags": tag_list}],
        }
        if sent is not None:
            request["AmazonSideAsn"] = sent
        vgw_id = ec2.create_vpn_gateway(**request)["VpnGateway"]["VpnGatewayId"]
        ctx.on_cleanup(lambda g=vgw_id: _remove_gateway(ctx, ec2, g))
        ctx.on_cleanup(lambda g=vgw_id: _release_from_vpc(ctx, ec2, vpc_id, g))
        assert re.fullmatch(r"vgw-[0-9a-f]+", vgw_id), f"{label}: CreateVpnGateway returned a malformed id {vgw_id!r}"

        ready = _poll(
            ctx,
            lambda g=vgw_id: _read_gateway(ec2, g),
            lambda g: g is not None and g["State"] == "available",
            what=f"{label} gateway to become available",
        )
        seen = (ready["Type"], ready["AmazonSideAsn"], ready.get("VpcAttachments", []))
        assert seen == ("ipsec.1", want_asn, []), (
            f"{label}: DescribeVpnGateways expected ('ipsec.1', {want_asn}, []), got {seen!r}"
        )

        # The ASN is a server-side filter key: its own value selects the gateway, another does not.
        matched = _poll(
            ctx,
            lambda a=want_asn: _ids_with_asn(ec2, marker, a),
            lambda ids, g=vgw_id: ids == [g],
            what=f"amazon-side-asn={want_asn} to select the {label} gateway",
        )
        assert matched == [vgw_id], f"{label}: amazon-side-asn={want_asn} selected {matched!r}"
        other_asn = 65000
        unmatched = _ids_with_asn(ec2, marker, other_asn)
        assert unmatched == [], f"{label}: amazon-side-asn={other_asn} must select nothing, got {unmatched!r}"

        ec2.attach_vpn_gateway(VpcId=vpc_id, VpnGatewayId=vgw_id)
        attached = _poll(
            ctx,
            lambda g=vgw_id: _read_gateway(ec2, g),
            lambda g: g is not None and g.get("VpcAttachments") == [{"VpcId": vpc_id, "State": "attached"}],
            what=f"{label} gateway attachment to reach attached",
        )
        assert attached["AmazonSideAsn"] == want_asn, (
            f"{label}: the attached gateway must keep ASN {want_asn}, got {attached['AmazonSideAsn']!r}"
        )
        in_vpc = ec2.describe_vpn_gateways(
            Filters=[
                {"Name": "attachment.vpc-id", "Values": [vpc_id]},
                {"Name": "attachment.state", "Values": ["attached"]},
            ]
        )["VpnGateways"]
        pairs = sorted((g["VpnGatewayId"], g["AmazonSideAsn"]) for g in in_vpc)
        assert pairs == [(vgw_id, want_asn)], (
            f"{label}: the VPC's attachment filter must list only this gateway with ASN {want_asn}, got {pairs!r}"
        )

        _release_from_vpc(ctx, ec2, vpc_id, vgw_id)
        _remove_gateway(ctx, ec2, vgw_id)


def _read_gateway(ec2, vgw_id):
    try:
        found = ec2.describe_vpn_gateways(VpnGatewayIds=[vgw_id])["VpnGateways"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidVpnGatewayID.NotFound":
            raise
        return None
    return found[0] if found else None


def _ids_with_asn(ec2, marker, asn):
    found = ec2.describe_vpn_gateways(
        Filters=[
            {"Name": "amazon-side-asn", "Values": [str(asn)]},
            {"Name": "tag:sim2real-marker", "Values": [marker]},
        ]
    )["VpnGateways"]
    return sorted(g["VpnGatewayId"] for g in found if g["State"] not in ("deleting", "deleted"))


def _poll(ctx, read, done, *, what, limit_s=300.0):
    """Read until done(value) holds; raise with the last value once the deadline passes."""
    left = ctx.time_left()
    cap = limit_s if left is None else max(5.0, min(limit_s, left - 60.0))
    deadline = time.monotonic() + cap
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {what}; last read {value!r}")
        time.sleep(2.0)


def _ignore_missing(call, code):
    try:
        call()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != code:
            raise


def _release_from_vpc(ctx, ec2, vpc_id, vgw_id):
    """Detach the gateway if the VPC still holds it, and wait until the attachment is detached."""
    gateway = _read_gateway(ec2, vgw_id)
    if gateway is None or all(a["State"] == "detached" for a in gateway.get("VpcAttachments", [])):
        return
    _ignore_missing(
        lambda: ec2.detach_vpn_gateway(VpcId=vpc_id, VpnGatewayId=vgw_id),
        "InvalidVpnGatewayAttachment.NotFound",
    )
    _poll(
        ctx,
        lambda: _read_gateway(ec2, vgw_id),
        lambda g: g is None or all(a["State"] == "detached" for a in g.get("VpcAttachments", [])),
        what="gateway detach",
    )


def _remove_gateway(ctx, ec2, vgw_id):
    """Delete the gateway if it still exists, and wait until it reads deleted or absent."""
    gateway = _read_gateway(ec2, vgw_id)
    if gateway is None or gateway["State"] == "deleted":
        return
    _ignore_missing(lambda: ec2.delete_vpn_gateway(VpnGatewayId=vgw_id), "InvalidVpnGatewayID.NotFound")
    _poll(
        ctx,
        lambda: _read_gateway(ec2, vgw_id),
        lambda g: g is None or g["State"] == "deleted",
        what="gateway deletion",
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
