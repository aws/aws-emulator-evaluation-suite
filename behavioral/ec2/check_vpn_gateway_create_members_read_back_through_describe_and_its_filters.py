"""vpn-gateway-create-members-read-back-through-describe-and-its-filters."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vpn-gateway-create-members-read-back-through-describe-and-its-filters"
GROUP = "vpn-gateway"
SERVICES = ["ec2"]

# Lowest value of the 32-bit private ASN range a virtual private gateway accepts.
_ASN = 4200000000


def _until(read, done, *, budget_s, what):
    """Re-read every 2 s until ``done`` holds; raise naming the last value when time runs out."""
    end = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > end:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s: last {value!r}")
        time.sleep(2)


def _remove(ec2, gateway_id):
    try:
        ec2.delete_vpn_gateway(VpnGatewayId=gateway_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidVpnGatewayID.NotFound":
            raise


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A gateway created with a 32-bit Amazon-side ASN and type ipsec.1 reads back with both through
    DescribeVpnGateways, by id and by matching filters; the zone it was sent is reported nowhere."""
    ec2 = ctx.client("ec2")
    marker = ctx.unique_name("sim2real-vgwrel-")
    zone = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}, {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
    )[0]

    created = ec2.create_vpn_gateway(
        Type="ipsec.1",
        AvailabilityZone=zone,
        AmazonSideAsn=_ASN,
        TagSpecifications=[{"ResourceType": "vpn-gateway", "Tags": [{"Key": "sim2real", "Value": marker}]}],
    )["VpnGateway"]
    gateway_id = created["VpnGatewayId"]
    ctx.on_cleanup(lambda g=gateway_id: _remove(ec2, g))
    assert re.fullmatch(r"vgw-[0-9a-f]{8,17}", gateway_id), f"gateway id shape: {gateway_id!r}"

    gw = _until(
        lambda: ec2.describe_vpn_gateways(VpnGatewayIds=[gateway_id])["VpnGateways"][0],
        lambda g: g["State"] != "pending",
        budget_s=120,
        what="the gateway leaving pending",
    )
    got = {k: gw.get(k) for k in ("State", "Type", "AmazonSideAsn")}
    want = {"State": "available", "Type": "ipsec.1", "AmazonSideAsn": _ASN}
    assert got == want, f"DescribeVpnGateways by id: expected {want!r}, got {got!r}"
    # A zone in the request is accepted, but neither the create nor the describe reports one.
    zones = (created.get("AvailabilityZone"), gw.get("AvailabilityZone"))
    assert zones == (None, None), f"create and describe reported zones {zones!r} for a gateway sent {zone!r}"

    def by_filters(tag=marker, asn=_ASN, kind="ipsec.1"):
        return [
            g["VpnGatewayId"]
            for g in ec2.describe_vpn_gateways(Filters=[
                {"Name": "tag:sim2real", "Values": [tag]},
                {"Name": "amazon-side-asn", "Values": [str(asn)]},
                {"Name": "type", "Values": [kind]},
            ])["VpnGateways"]
        ]

    matched = _until(by_filters, lambda ids: ids == [gateway_id], budget_s=60,
                     what="the filtered listing naming the gateway")
    assert matched == [gateway_id], f"matching filters returned {matched!r}"
    # Each filter alone excludes the gateway once its value differs and the other two still match.
    misses = {
        "amazon-side-asn": by_filters(asn=_ASN + 1),
        "type": by_filters(kind="ipsec.2"),
        "tag:sim2real": by_filters(tag=marker + "-other"),
    }
    assert misses == {k: [] for k in misses}, f"a filter with a non-matching value still matched: {misses!r}"

    ec2.delete_vpn_gateway(VpnGatewayId=gateway_id)
    final = _until(
        lambda: ec2.describe_vpn_gateways(VpnGatewayIds=[gateway_id])["VpnGateways"][0]["State"],
        lambda s: s == "deleted",
        budget_s=120,
        what="the deleted state",
    )
    assert final == "deleted", f"after DeleteVpnGateway the state is {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
