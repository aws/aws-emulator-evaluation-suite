"""vpn-connection-naming-both-gateway-kinds-rejected."""
from __future__ import annotations

import hashlib
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vpn-connection-naming-both-gateway-kinds-rejected"
GROUP = "site-to-site-vpn"
SERVICES = ["ec2"]


def _labels(kind: str, name: str) -> list:
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": CHECK},
                                            {"Key": "Name", "Value": name}]}]


def _until(read, ok, label: str, budget_s: float):
    """Poll ``read``, backing off from 2 s, until ``ok`` holds; raise with the last answer otherwise."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    answer = read()
    while not ok(answer):
        if time.monotonic() > deadline:
            raise AssertionError(f"{label}: still {answer!r} after {budget_s:.0f}s")
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)
        answer = read()
    return answer


def _capped(ctx, want: float, keep: float) -> float:
    left = ctx.time_left()
    return want if left is None else max(30.0, min(want, left - keep))


def _gateway_state(describe, key: str, id_name: str, gw_id: str, missing: str) -> str:
    try:
        rows = describe(**{id_name: [gw_id]})[key]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == missing:
            return "deleted"
        raise
    return rows[0]["State"] if rows else "deleted"


def _connections_on(ec2, cgw_id: str) -> dict:
    rows = ec2.describe_vpn_connections(
        Filters=[{"Name": "customer-gateway-id", "Values": [cgw_id]}])["VpnConnections"]
    return {r["VpnConnectionId"]: r["State"] for r in rows}


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; success means the request was wrongly taken."""
    try:
        made = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected CreateVpnConnection to be refused, it created {made!r}")


def _drop(fn, *gone_codes: str):
    """A teardown for ``fn`` that waits out a gateway still held by a connection that just went."""
    def undo() -> None:
        for attempt in range(8):
            try:
                fn()
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code in gone_codes:
                    return
                if code != "IncorrectState" or attempt == 7:
                    raise
            time.sleep(min(5 * 2 ** attempt, 60))
    return undo


def _drop_connection(ec2, vpn_id: str) -> None:
    """Delete a connection and wait until it reads deleted, so the gateways it used can go."""
    _drop(lambda: ec2.delete_vpn_connection(VpnConnectionId=vpn_id),
          "InvalidVpnConnectionID.NotFound")()
    _until(lambda: _connections_on_id(ec2, vpn_id), lambda s: s == "deleted", "connection deleted", 600)


def _connections_on_id(ec2, vpn_id: str) -> str:
    try:
        return ec2.describe_vpn_connections(VpnConnectionIds=[vpn_id])["VpnConnections"][0]["State"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidVpnConnectionID.NotFound":
            return "deleted"
        raise


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateVpnConnection takes a virtual private gateway or a transit gateway, never both: naming
    both is refused and creates nothing, while the same request with one gateway succeeds.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_CreateVpnConnection.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-bothgw-")
    # A customer gateway with an address and ASN already in use is returned, not created, so both
    # come from this run's unique name.
    digest = hashlib.sha256(name.encode()).digest()
    address = f"198.51.100.{10 + digest[0] % 240}"
    asn = 65000 + int.from_bytes(digest[1:3], "big") % 500

    tgw_id = ec2.create_transit_gateway(
        Description=name, TagSpecifications=_labels("transit-gateway", name))[
        "TransitGateway"]["TransitGatewayId"]
    ctx.on_cleanup(_drop(lambda: ec2.delete_transit_gateway(TransitGatewayId=tgw_id),
                         "InvalidTransitGatewayID.NotFound"))
    assert re.fullmatch(r"tgw-[0-9a-f]{8,17}", tgw_id), f"transit gateway id {tgw_id!r}"

    vgw_id = ec2.create_vpn_gateway(
        Type="ipsec.1", TagSpecifications=_labels("vpn-gateway", name))["VpnGateway"]["VpnGatewayId"]
    ctx.on_cleanup(_drop(lambda: ec2.delete_vpn_gateway(VpnGatewayId=vgw_id),
                         "InvalidVpnGatewayID.NotFound"))
    assert re.fullmatch(r"vgw-[0-9a-f]{8,17}", vgw_id), f"virtual private gateway id {vgw_id!r}"

    cgw_id = ec2.create_customer_gateway(
        Type="ipsec.1", PublicIp=address, BgpAsn=asn,
        TagSpecifications=_labels("customer-gateway", name))["CustomerGateway"]["CustomerGatewayId"]
    ctx.on_cleanup(_drop(lambda: ec2.delete_customer_gateway(CustomerGatewayId=cgw_id),
                         "InvalidCustomerGatewayID.NotFound"))
    assert re.fullmatch(r"cgw-[0-9a-f]{8,17}", cgw_id), f"customer gateway id {cgw_id!r}"

    _until(lambda: _gateway_state(ec2.describe_vpn_gateways, "VpnGateways", "VpnGatewayIds", vgw_id,
                                  "InvalidVpnGatewayID.NotFound"),
           lambda s: s == "available", "virtual private gateway available", _capped(ctx, 300, 900))
    _until(lambda: _gateway_state(ec2.describe_transit_gateways, "TransitGateways",
                                  "TransitGatewayIds", tgw_id, "InvalidTransitGatewayID.NotFound"),
           lambda s: s == "available", "transit gateway available", _capped(ctx, 600, 800))

    request = {"Type": "ipsec.1", "CustomerGatewayId": cgw_id,
               "TagSpecifications": _labels("vpn-connection", name)}

    control = ec2.create_vpn_connection(VpnGatewayId=vgw_id, **request)["VpnConnection"]
    control_id = control["VpnConnectionId"]
    ctx.on_cleanup(lambda: _drop_connection(ec2, control_id))
    assert re.fullmatch(r"vpn-[0-9a-f]{8,17}", control_id), f"control connection id {control_id!r}"
    assert control["VpnGatewayId"] == vgw_id, f"control names {control.get('VpnGatewayId')!r}"

    code, message = _refused(
        lambda: ec2.create_vpn_connection(VpnGatewayId=vgw_id, TransitGatewayId=tgw_id, **request))
    assert (code, message) == (
        "InvalidParameterValue",
        "The request must not contain both parameter vpnGatewayId and transitGatewayId",
    ), (
        f"naming both gateways answered {code!r}: {message!r}"
    )

    on_cgw = _until(lambda: _connections_on(ec2, cgw_id), lambda m: control_id in m,
                    "control connection listed", 60)
    assert set(on_cgw) == {control_id}, (
        f"connections on this customer gateway are {sorted(on_cgw)!r}; only the control should exist"
    )

    _drop_connection(ec2, control_id)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
