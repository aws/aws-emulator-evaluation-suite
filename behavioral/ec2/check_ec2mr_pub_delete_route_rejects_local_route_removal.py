"""ec2mr-pub-delete-route-rejects-local-route-removal."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ec2mr-pub-delete-route-rejects-local-route-removal"
GROUP = "public-subnet-route-rejection"
SERVICES = ["ec2"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """The implicit `local` route cannot be deleted, while the caller-created default route can.

    A route table always carries a `local` route the caller never created; DeleteRoute on it is
    refused and it survives unchanged, while the caller's own 0.0.0.0/0 route is removed normally.
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-ec2mr-")
    cidr = "10.193.0.0/16"

    vpc = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=_tags("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _drop_vpc(ctx, vpc))
    _poll_until(lambda: ec2.describe_vpcs(VpcIds=[vpc])["Vpcs"][0]["State"],
                lambda s: s == "available", description=f"vpc {vpc} available")

    igw = ec2.create_internet_gateway(
        TagSpecifications=_tags("internet-gateway", name))["InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(lambda: _drop_igw(ctx, igw, vpc))
    ec2.attach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)

    rtb = ec2.create_route_table(VpcId=vpc, TagSpecifications=_tags("route-table", name))[
        "RouteTable"]["RouteTableId"]
    ctx.on_cleanup(lambda: _drop_rt(ctx, rtb))
    ec2.create_route(RouteTableId=rtb, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw)

    # A brand-new table already carries the local route nobody created.
    local = [r for r in _table(ec2, rtb)["Routes"] if r.get("DestinationCidrBlock") == cidr]
    assert len(local) == 1, (
        f"route table {rtb!r} should carry exactly one implicit local route for {cidr!r}, it carries "
        f"{local!r}"
    )
    assert local[0].get("GatewayId") == "local", (
        f"the implicit route for {cidr!r} targets {local[0].get('GatewayId')!r}, expected 'local'"
    )

    # --- break exactly one thing: delete the route the service owns --------------------------- #
    got = _error(lambda: ec2.delete_route(RouteTableId=rtb, DestinationCidrBlock=cidr))
    assert got == (
        "InvalidParameterValue", f"cannot remove local route {cidr} in route table {rtb}"
    ), f"DeleteRoute on the local route {cidr!r} in {rtb!r} returned {got!r}"

    # --- the effect is ABSENT: the local route survives, unchanged ---------------------------- #
    after = [r for r in _table(ec2, rtb)["Routes"] if r.get("DestinationCidrBlock") == cidr]
    assert after == local, (
        f"the local route changed on a REJECTED delete: before {local!r}, after {after!r}"
    )

    # --- the positive control: the caller's own default route IS removable -------------------- #
    assert _is_public(_table(ec2, rtb)), (
        f"route table {rtb!r} does not derive as public before the control delete: "
        f"{_table(ec2, rtb)['Routes']!r}"
    )
    ec2.delete_route(RouteTableId=rtb, DestinationCidrBlock="0.0.0.0/0")
    # DeleteRoute returns before DescribeRouteTables stops reporting the entry — measured against
    # real AWS, the route was still listed on the read immediately following a successful delete. So
    # poll to the observable condition rather than asserting the first read; a bare assert here reads
    # as a fidelity failure and is a race.
    final = _poll_until(
        lambda: _table(ec2, rtb),
        lambda t: not [r for r in t["Routes"] if r.get("DestinationCidrBlock") == "0.0.0.0/0"],
        timeout_s=60.0, interval_s=2.0,
        description=f"the 0.0.0.0/0 route is gone from {rtb}",
    )
    assert not [r for r in final["Routes"] if r.get("DestinationCidrBlock") == "0.0.0.0/0"], (
        f"the 0.0.0.0/0 route survived an ACCEPTED delete: {final['Routes']!r}"
    )
    assert not _is_public(final), (
        f"route table {rtb!r} still derives as public after its default route was deleted: "
        f"{final['Routes']!r}"
    )
    assert [r for r in final["Routes"] if r.get("DestinationCidrBlock") == cidr] == local, (
        f"deleting the default route also disturbed the local route: {final['Routes']!r}"
    )


def _poll_until(probe, predicate, *, timeout_s=120.0, interval_s=2.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _error(fn) -> tuple[str, str]:
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error")


def _tags(kind: str, name: str) -> list[dict]:
    return [{"ResourceType": kind,
             "Tags": [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": "ec2-multiregion"}]}]


def _table(ec2, rtb: str) -> dict:
    tables = ec2.describe_route_tables(RouteTableIds=[rtb])["RouteTables"]
    assert len(tables) == 1, f"describe_route_tables({rtb!r}) returned {len(tables)} tables"
    return tables[0]


def _is_public(table: dict) -> bool:
    return any(r.get("DestinationCidrBlock") == "0.0.0.0/0"
               and str(r.get("GatewayId", "")).startswith("igw-")
               for r in table.get("Routes") or [])


def _drop_rt(ctx, rtb: str) -> None:
    ec2 = ctx.client("ec2")
    try:
        for t in ec2.describe_route_tables(RouteTableIds=[rtb])["RouteTables"]:
            for a in t.get("Associations") or []:
                if not a.get("Main"):
                    ec2.disassociate_route_table(AssociationId=a["RouteTableAssociationId"])
        ec2.delete_route_table(RouteTableId=rtb)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidRouteTableID.NotFound":
            raise


def _drop_igw(ctx, igw: str, vpc: str) -> None:
    ec2 = ctx.client("ec2")
    try:
        ec2.detach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in (
            "Gateway.NotAttached", "InvalidInternetGatewayID.NotFound", "InvalidVpcID.NotFound",
        ):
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
