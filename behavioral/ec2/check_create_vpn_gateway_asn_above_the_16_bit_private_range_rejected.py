"""create-vpn-gateway-asn-above-the-16-bit-private-range-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-vpn-gateway-asn-above-the-16-bit-private-range-rejected"
GROUP = "vpn-gateway"
SERVICES = ["ec2"]

_TOP_16_BIT = 65534


def _refusal(fn):
    """The (code, message) the call is refused with; an accepted call raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded and returned {result!r}")


def _drop(ec2, gateway_id):
    try:
        ec2.delete_vpn_gateway(VpnGatewayId=gateway_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidVpnGatewayID.NotFound":
            raise


def _tagged(ec2, marker):
    return sorted(
        (g["VpnGatewayId"], g["AmazonSideAsn"])
        for g in ec2.describe_vpn_gateways(Filters=[{"Name": "tag:sim2real", "Values": [marker]}])["VpnGateways"]
        if g["State"] != "deleted"
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateVpnGateway refuses AmazonSideAsn 65535, one past the 16-bit private range, with
    InvalidParameterValue and creates nothing, while 65534 creates a gateway carrying that ASN."""
    ec2 = ctx.client("ec2")
    marker = ctx.unique_name("sim2real-vgwasn-")
    spec = [{"ResourceType": "vpn-gateway", "Tags": [{"Key": "sim2real", "Value": marker}]}]

    def create(asn):
        gateway = ec2.create_vpn_gateway(Type="ipsec.1", AmazonSideAsn=asn, TagSpecifications=spec)["VpnGateway"]
        ctx.on_cleanup(lambda g=gateway["VpnGatewayId"]: _drop(ec2, g))
        return gateway

    bad = _TOP_16_BIT + 1
    got = _refusal(lambda: create(bad))
    want = ("InvalidParameterValue", f"Value ({bad}) for parameter amazonSideAsn is invalid.")
    assert got == want, f"AmazonSideAsn {bad}: expected {want!r}, got {got!r}"

    gateway_id = create(_TOP_16_BIT)["VpnGatewayId"]
    assert re.fullmatch(r"vgw-[0-9a-f]{8,17}", gateway_id), f"gateway id shape: {gateway_id!r}"
    end = time.monotonic() + 60
    while True:
        seen = _tagged(ec2, marker)
        if seen == [(gateway_id, _TOP_16_BIT)] or time.monotonic() > end:
            break
        time.sleep(2)
    assert seen == [(gateway_id, _TOP_16_BIT)], (
        f"only the accepted gateway with ASN {_TOP_16_BIT} should exist under the run's tag, got {seen!r}"
    )
    # Later reads still show only the accepted gateway, so the refused request created nothing late.
    for _ in range(3):
        time.sleep(3)
        later = _tagged(ec2, marker)
        assert later == [(gateway_id, _TOP_16_BIT)], (
            f"a later read under the run's tag should still hold only the ASN {_TOP_16_BIT} gateway, got {later!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
