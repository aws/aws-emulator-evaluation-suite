"""vpn-gateway-amazon-side-asn-outside-private-range-rejected."""

from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vpn-gateway-amazon-side-asn-outside-private-range-rejected"
GROUP = "vpn-gateway"
SERVICES = ["ec2"]

_EXPECTED_MESSAGE = "Value ({asn}) for parameter amazonSideAsn is invalid."


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """CreateVpnGateway refuses an AmazonSideAsn one past the top of either private range.

    65535 and 4294967295 fail with InvalidParameterValue and create nothing; 65534 and 4294967294 succeed.
    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_CreateVpnGateway.html
    """
    ec2 = ctx.client("ec2")
    marker = ctx.unique_name("sim2real-vgwbad-")

    for legal, past in ((65534, 65535), (4294967294, 4294967295)):
        refused_marker = f"{marker}-{past}"
        code, message = _refusal(lambda m=refused_marker, a=past: _create(ctx, ec2, m, a))
        want = ("InvalidParameterValue", _EXPECTED_MESSAGE.format(asn=past))
        assert (code, message) == want, (
            f"CreateVpnGateway AmazonSideAsn={past}: expected {want!r}, got {(code, message)!r}"
        )
        leaked = _by_marker(ec2, refused_marker)
        assert leaked == [], f"the refused ASN {past} must create no gateway, found {leaked!r}"

        legal_marker = f"{marker}-{legal}"
        vgw_id = _create(ctx, ec2, legal_marker, legal)
        gateway = _wait(
            lambda g=vgw_id: ec2.describe_vpn_gateways(VpnGatewayIds=[g])["VpnGateways"],
            lambda found: bool(found) and found[0]["State"] == "available",
            what=f"gateway with ASN {legal} available",
        )[0]
        assert gateway["AmazonSideAsn"] == legal, (
            f"the in-range neighbour {legal} must be kept, got {gateway['AmazonSideAsn']!r}"
        )
        listed = _wait(
            lambda m=legal_marker: _by_marker(ec2, m),
            lambda ids: ids == [vgw_id],
            what=f"tag filter for ASN {legal}",
        )
        assert listed == [vgw_id], f"tag filter for ASN {legal}: got {listed!r}"


def _create(ctx, ec2, marker, asn):
    vgw_id = ec2.create_vpn_gateway(
        Type="ipsec.1",
        AmazonSideAsn=asn,
        TagSpecifications=[
            {
                "ResourceType": "vpn-gateway",
                "Tags": [{"Key": "sim2real", "Value": "1"}, {"Key": "sim2real-marker", "Value": marker}],
            }
        ],
    )["VpnGateway"]["VpnGatewayId"]
    ctx.on_cleanup(lambda: _delete_gateway(ec2, vgw_id))
    assert re.fullmatch(r"vgw-[0-9a-f]+", vgw_id), f"CreateVpnGateway returned an id of the wrong shape: {vgw_id!r}"
    return vgw_id


def _by_marker(ec2, marker):
    found = ec2.describe_vpn_gateways(
        Filters=[{"Name": "tag:sim2real-marker", "Values": [marker]}]
    )["VpnGateways"]
    return sorted(g["VpnGatewayId"] for g in found if g["State"] != "deleted")


def _refusal(call):
    """The (code, message) the call is refused with; a success raises AssertionError."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded and returned {result!r}")


def _wait(read, done, *, what, timeout_s=180.0):
    """Read until done(value) holds; raise with the last value when the deadline passes."""
    deadline = time.monotonic() + timeout_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {what}; last read {value!r}")
        time.sleep(2.0)


def _delete_gateway(ec2, vgw_id):
    try:
        ec2.delete_vpn_gateway(VpnGatewayId=vgw_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidVpnGatewayID.NotFound":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
