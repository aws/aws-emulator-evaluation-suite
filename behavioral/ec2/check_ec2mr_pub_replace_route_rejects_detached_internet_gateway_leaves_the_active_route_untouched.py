"""ec2mr-pub-replace-route-rejects-detached-internet-gateway-leaves-the-active-route-untouched."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = (
    "ec2mr-pub-replace-route-rejects-detached-internet-gateway-leaves-the-active-route-untouched"
)
GROUP = "public-subnet-route-rejection"
SERVICES = ["ec2"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ReplaceRoute onto an unattached internet gateway is rejected, and the table's existing
    active default route is left untouched: an update that cannot complete must not advance the
    public-subnet derivation it would otherwise flip.
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-ec2mr-")

    vpc = ec2.create_vpc(CidrBlock="10.191.0.0/16",
                         TagSpecifications=_tags("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _drop_vpc(ctx, vpc))
    _poll_until(lambda: ec2.describe_vpcs(VpcIds=[vpc])["Vpcs"][0]["State"],
                lambda s: s == "available", description=f"vpc {vpc} available")

    igw_live = ec2.create_internet_gateway(
        TagSpecifications=_tags("internet-gateway", name))["InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(lambda: _drop_igw(ctx, igw_live, vpc))
    ec2.attach_internet_gateway(InternetGatewayId=igw_live, VpcId=vpc)

    rtb = ec2.create_route_table(VpcId=vpc, TagSpecifications=_tags("route-table", name))[
        "RouteTable"]["RouteTableId"]
    ctx.on_cleanup(lambda: _drop_rt(ctx, rtb))

    # --- baseline: the subnet is public through the LIVE, attached gateway -------------------- #
    ec2.create_route(RouteTableId=rtb, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw_live)
    # CreateRoute returns before DescribeRouteTables reports the entry -- measured against real
    # AWS. Poll to the observable condition; a bare read here is a race that reads as a fidelity
    # failure.
    baseline = _poll_until(
        lambda: _table(ec2, rtb),
        lambda t: [r for r in t["Routes"] if r.get("DestinationCidrBlock") == "0.0.0.0/0"],
        timeout_s=60.0, interval_s=2.0, description=f"the 0.0.0.0/0 route appears in {rtb}")
    assert _default_route(baseline) == (igw_live, "active"), (
        f"baseline default route is {_default_route(baseline)!r}, expected ({igw_live!r}, 'active')"
    )
    assert _is_public(baseline), (
        f"route table {rtb!r} does not derive as public at baseline: {baseline['Routes']!r}"
    )

    # --- break exactly one thing: retarget the SAME route onto a gateway that is NOT attached - #
    igw_stray = ec2.create_internet_gateway(
        TagSpecifications=_tags("internet-gateway", name + "-stray")
    )["InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(lambda: _drop_igw(ctx, igw_stray, vpc))

    code, message = _client_error(lambda: ec2.replace_route(
        RouteTableId=rtb, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw_stray))
    assert code == "InvalidParameterValue", (
        f"ReplaceRoute onto the unattached gateway {igw_stray!r} returned {code!r}, expected "
        f"'InvalidParameterValue'"
    )
    expected_message = f"route table {rtb} and network gateway {igw_stray} belong to different networks"
    assert message == expected_message, f"expected message {expected_message!r}, got {message!r}"

    # --- the effect is ABSENT: the rejected update left the ACTIVE route exactly as it was ----- #
    after_reject = _table(ec2, rtb)
    assert _default_route(after_reject) == (igw_live, "active"), (
        f"after the rejected ReplaceRoute the default route is {_default_route(after_reject)!r}, "
        f"expected the untouched ({igw_live!r}, 'active')"
    )
    assert _is_public(after_reject), (
        f"route table {rtb!r} stopped deriving as public after a REJECTED ReplaceRoute: "
        f"{after_reject['Routes']!r}"
    )

    # --- the positive control, in the same file: attach, and the identical call succeeds ------ #
    # A VPC holds at most one attached internet gateway, so the swap this scenario models --
    # retiring igw_live for igw_stray -- detaches the old one first.
    ec2.detach_internet_gateway(InternetGatewayId=igw_live, VpcId=vpc)
    ec2.attach_internet_gateway(InternetGatewayId=igw_stray, VpcId=vpc)
    ec2.replace_route(RouteTableId=rtb, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw_stray)
    after_attach = _poll_until(
        lambda: _table(ec2, rtb),
        lambda t: _default_route(t) == (igw_stray, "active"),
        timeout_s=60.0, interval_s=2.0,
        description=f"the default route in {rtb} retargets to {igw_stray}")
    assert _default_route(after_attach) == (igw_stray, "active"), (
        f"after attaching, the default route should target {igw_stray!r}, got "
        f"{_default_route(after_attach)!r}"
    )
    assert _is_public(after_attach), (
        f"route table {rtb!r} does not derive as public after ReplaceRoute retargets to "
        f"{igw_stray}: {after_attach['Routes']!r}"
    )


# ----- helpers -----
def _poll_until(probe, predicate, *, timeout_s=120.0, interval_s=2.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _client_error(fn) -> tuple[str, str]:
    """The AWS (code, message) fn() raises; RAISES when the call succeeds.

    Returning a falsy sentinel on success would turn the strongest signal available -- an
    emulator accepting input real AWS rejects -- into something that reads like a naming
    difference.
    """
    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error")


def _tags(kind: str, name: str) -> list[dict]:
    return [{"ResourceType": kind,
             "Tags": [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": "ec2-multiregion"}]}]


def _table(ec2, rtb: str) -> dict:
    tables = ec2.describe_route_tables(RouteTableIds=[rtb])["RouteTables"]
    assert len(tables) == 1, f"describe_route_tables({rtb!r}) returned {len(tables)} tables"
    return tables[0]


def _default_route(table: dict) -> tuple[str | None, str | None]:
    defaults = [r for r in table.get("Routes") or [] if r.get("DestinationCidrBlock") == "0.0.0.0/0"]
    assert len(defaults) == 1, f"expected exactly one 0.0.0.0/0 route, found {defaults!r}"
    return defaults[0].get("GatewayId"), defaults[0].get("State")


def _is_public(table: dict) -> bool:
    return any(r.get("DestinationCidrBlock") == "0.0.0.0/0"
               and str(r.get("GatewayId", "")).startswith("igw-")
               for r in table.get("Routes") or [])


def _drop_rt(ctx, rtb: str) -> None:
    try:
        ctx.client("ec2").delete_route_table(RouteTableId=rtb)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidRouteTableID.NotFound":
            raise


def _drop_igw(ctx, igw: str, vpc: str) -> None:
    """Detach BEFORE delete: an attached internet gateway raises DependencyViolation."""
    ec2 = ctx.client("ec2")
    try:
        ec2.detach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("Gateway.NotAttached",
                                                  "InvalidInternetGatewayID.NotFound"):
            raise
    try:
        ec2.delete_internet_gateway(InternetGatewayId=igw)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidInternetGatewayID.NotFound":
            raise


def _drop_vpc(ctx, vpc: str) -> None:
    try:
        ctx.client("ec2").delete_vpc(VpcId=vpc)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidVpcID.NotFound":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
