"""create-vpn-connection-without-cidrs-defaults-both-ipv4-networks-to-any."""

from __future__ import annotations

import hashlib
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-vpn-connection-without-cidrs-defaults-both-ipv4-networks-to-any"
GROUP = "site-to-site-vpn"
SERVICES = ["ec2"]

_ANY_V4 = "0.0.0.0/0"


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _tags(kind, label):
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": label}]}]


def _poll(read, done, what, *, budget_s):
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s}s; last {value!r}")
        time.sleep(2)


def _connection(ec2, vpn_id):
    rows = ec2.describe_vpn_connections(VpnConnectionIds=[vpn_id])["VpnConnections"]
    assert len(rows) == 1, f"expected one VPN connection for its id, got {len(rows)}"
    return rows[0]


def _delete_connection(ec2, vpn_id):
    """Delete the VPN connection and wait until it reads deleted, so its gateways can go."""
    ec2.delete_vpn_connection(VpnConnectionId=vpn_id)
    _poll(lambda: _connection(ec2, vpn_id)["State"], lambda s: s == "deleted",
          "VPN connection deleted", budget_s=600)


def _delete_retrying(delete, budget_s=300):
    """Delete a gateway, waiting out IncorrectState while a just-deleted connection lets go of it."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    for _ in range(10):
        try:
            delete()
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "IncorrectState" or time.monotonic() > deadline:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30)
    delete()


def _customer_gateway(ctx, ec2, label, octet_seed):
    """A customer gateway on a documentation address and private ASN derived from this run's name."""
    digest = hashlib.sha256(f"{label}/{octet_seed}".encode()).digest()
    address = f"198.51.100.{1 + digest[0] % 254}"
    asn = 64512 + int.from_bytes(digest[1:3], "big") % 1000
    cgw = ec2.create_customer_gateway(
        Type="ipsec.1", PublicIp=address, BgpAsn=asn,
        TagSpecifications=_tags("customer-gateway", label),
    )["CustomerGateway"]
    cgw_id = cgw["CustomerGatewayId"]
    ctx.on_cleanup(_teardown(
        lambda c=cgw_id: _delete_retrying(lambda: ec2.delete_customer_gateway(CustomerGatewayId=c)),
        "InvalidCustomerGatewayID.NotFound",
    ))
    assert re.fullmatch(r"cgw-[0-9a-f]{8,17}", cgw_id), f"CustomerGatewayId form: {cgw_id!r}"
    return cgw_id


@tags(
    "axis:happy-path",
    "cap:c1",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """A VPN connection created with no network CIDRs reads back both its local (customer) and
    remote (AWS) IPv4 networks as 0.0.0.0/0, while a twin given CIDRs keeps exactly those.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_VpnConnectionOptionsSpecification.html
    """
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-vpn-cidr-")

    vgw_id = ec2.create_vpn_gateway(
        Type="ipsec.1", TagSpecifications=_tags("vpn-gateway", label)
    )["VpnGateway"]["VpnGatewayId"]
    ctx.on_cleanup(_teardown(
        lambda: _delete_retrying(lambda: ec2.delete_vpn_gateway(VpnGatewayId=vgw_id)),
        "InvalidVpnGatewayID.NotFound",
    ))
    assert re.fullmatch(r"vgw-[0-9a-f]{8,17}", vgw_id), f"VpnGatewayId form: {vgw_id!r}"
    _poll(lambda: ec2.describe_vpn_gateways(VpnGatewayIds=[vgw_id])["VpnGateways"][0]["State"],
          lambda s: s == "available", "virtual private gateway available", budget_s=120)

    plain_cgw = _customer_gateway(ctx, ec2, label, "plain")
    narrow_cgw = _customer_gateway(ctx, ec2, label, "narrow")
    assert plain_cgw != narrow_cgw, "two customer gateways on different addresses share one id"

    plain_id = ec2.create_vpn_connection(
        Type="ipsec.1", CustomerGatewayId=plain_cgw, VpnGatewayId=vgw_id,
        TagSpecifications=_tags("vpn-connection", label),
    )["VpnConnection"]["VpnConnectionId"]
    ctx.on_cleanup(_teardown(lambda v=plain_id: _delete_connection(ec2, v),
                             "InvalidVpnConnectionID.NotFound"))
    assert re.fullmatch(r"vpn-[0-9a-f]{8,17}", plain_id), f"VpnConnectionId form: {plain_id!r}"

    local_cidr, remote_cidr = "10.61.0.0/16", "10.62.0.0/16"
    narrow_id = ec2.create_vpn_connection(
        Type="ipsec.1", CustomerGatewayId=narrow_cgw, VpnGatewayId=vgw_id,
        Options={"LocalIpv4NetworkCidr": local_cidr, "RemoteIpv4NetworkCidr": remote_cidr},
        TagSpecifications=_tags("vpn-connection", label),
    )["VpnConnection"]["VpnConnectionId"]
    ctx.on_cleanup(_teardown(lambda v=narrow_id: _delete_connection(ec2, v),
                             "InvalidVpnConnectionID.NotFound"))
    assert re.fullmatch(r"vpn-[0-9a-f]{8,17}", narrow_id), f"VpnConnectionId form: {narrow_id!r}"

    def options(vpn_id):
        return _poll(lambda: _connection(ec2, vpn_id).get("Options", {}),
                     lambda o: "LocalIpv4NetworkCidr" in o and "RemoteIpv4NetworkCidr" in o,
                     "VPN connection options populated", budget_s=120)

    plain = options(plain_id)
    assert (plain["LocalIpv4NetworkCidr"], plain["RemoteIpv4NetworkCidr"]) == (_ANY_V4, _ANY_V4), (
        "a connection created without CIDRs reads local/remote "
        f"{(plain['LocalIpv4NetworkCidr'], plain['RemoteIpv4NetworkCidr'])!r}, expected both {_ANY_V4!r}"
    )
    assert plain.get("TunnelInsideIpVersion") == "ipv4", (
        f"default tunnel inside IP version {plain.get('TunnelInsideIpVersion')!r}, expected 'ipv4'"
    )
    narrow = options(narrow_id)
    assert (narrow["LocalIpv4NetworkCidr"], narrow["RemoteIpv4NetworkCidr"]) == (local_cidr, remote_cidr), (
        "a connection created with CIDRs reads local/remote "
        f"{(narrow['LocalIpv4NetworkCidr'], narrow['RemoteIpv4NetworkCidr'])!r}, "
        f"expected {(local_cidr, remote_cidr)!r}"
    )

    for vpn_id in (narrow_id, plain_id):
        _delete_connection(ec2, vpn_id)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
