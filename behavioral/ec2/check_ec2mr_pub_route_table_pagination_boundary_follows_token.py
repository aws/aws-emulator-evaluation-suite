"""ec2mr-pub-route-table-pagination-boundary-follows-token."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ec2mr-pub-route-table-pagination-boundary-follows-token"
GROUP = "public-subnet-derivation-routes"
SERVICES = ["ec2"]

#: EC2 rejects MaxResults below 5 client-side (botocore: "valid min value: 5"), so 5 is the smallest
#: page the boundary can be probed at, and the VPC must therefore hold more than 5 tables.
_PAGE = 5


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Public-subnet derivation sees every route table across a NextToken boundary, not just page one.

    A table left off an early page takes its VPC's main-table fallback with it, so the token walk
    must reproduce the unpaginated set exactly, with no duplicates and no token on the final page.
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-ec2mr-")

    vpc = ec2.create_vpc(CidrBlock="10.196.0.0/16",
                         TagSpecifications=_tags("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _drop_vpc(ctx, vpc))
    _poll_until(lambda: ec2.describe_vpcs(VpcIds=[vpc])["Vpcs"][0]["State"],
                lambda s: s == "available", description=f"vpc {vpc} available")

    igw = ec2.create_internet_gateway(
        TagSpecifications=_tags("internet-gateway", name))["InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(lambda: _drop_igw(ctx, igw, vpc))
    ec2.attach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)

    # The new VPC already has its main table, so _PAGE + 1 more takes it past two pages, and one of
    # them carries the default route so the PUBLIC set also has to survive the boundary.
    created: list[str] = []
    for i in range(_PAGE + 1):
        rtb = ec2.create_route_table(
            VpcId=vpc, TagSpecifications=_tags("route-table", f"{name}-{i}"))[
            "RouteTable"]["RouteTableId"]
        ctx.on_cleanup(lambda r=rtb: _drop_rt(ctx, r))
        created.append(rtb)
    ec2.create_route(RouteTableId=created[-1], DestinationCidrBlock="0.0.0.0/0", GatewayId=igw)

    vpc_filter = [{"Name": "vpc-id", "Values": [vpc]}]
    unpaginated = {t["RouteTableId"] for t in ec2.describe_route_tables(
        Filters=vpc_filter)["RouteTables"]}
    assert len(unpaginated) == _PAGE + 2, (
        f"VPC {vpc!r} should hold {_PAGE + 2} route tables (its main table plus {_PAGE + 1} created), "
        f"the unpaginated listing returned {len(unpaginated)}: {sorted(unpaginated)!r}"
    )

    # --- the token walk, done by hand so the page structure itself is asserted ---------------- #
    pages: list[list[str]] = []
    tokens: list[str | None] = []
    kwargs = {"Filters": vpc_filter, "MaxResults": _PAGE}
    while True:
        resp = ec2.describe_route_tables(**kwargs)
        pages.append([t["RouteTableId"] for t in resp["RouteTables"]])
        token = resp.get("NextToken")
        tokens.append(token)
        if not token:
            break
        kwargs["NextToken"] = token
        assert len(pages) <= 10, f"the token walk did not terminate after {len(pages)} pages"

    assert len(pages) >= 2, (
        f"MaxResults={_PAGE} over {len(unpaginated)} route tables returned {len(pages)} page(s) "
        f"({[len(p) for p in pages]!r}) — the boundary was never crossed, so MaxResults is being "
        f"ignored"
    )
    assert all(len(p) <= _PAGE for p in pages), (
        f"a page exceeded MaxResults={_PAGE}: page sizes were {[len(p) for p in pages]!r}"
    )
    assert tokens[-1] is None, (
        f"the final page carries NextToken={tokens[-1]!r}; a terminating page must omit it, or a "
        f"caller loops forever"
    )
    flat = [rtb for p in pages for rtb in p]
    assert len(flat) == len(set(flat)), (
        f"the token walk returned duplicates across pages: {sorted(flat)!r}"
    )
    assert set(flat) == unpaginated, (
        f"the paginated walk returned {sorted(set(flat))!r}, the unpaginated call returned "
        f"{sorted(unpaginated)!r}"
    )

    # --- and the DERIVATION over the paginated walk finds the one public table ---------------- #
    walked = [t for page in ec2.get_paginator("describe_route_tables").paginate(
        Filters=vpc_filter, PaginationConfig={"PageSize": _PAGE}) for t in page["RouteTables"]]
    public = {t["RouteTableId"] for t in walked if _is_public(t)}
    assert public == {created[-1]}, (
        f"the derivation over the paginated walk found public tables {sorted(public)!r}, expected "
        f"exactly {[created[-1]]!r} — the table carrying the default route was created LAST, so it is "
        f"the one a truncated listing loses"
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


def _tags(kind: str, name: str) -> list[dict]:
    return [{"ResourceType": kind,
             "Tags": [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": "ec2-multiregion"}]}]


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
                    try:
                        ec2.disassociate_route_table(AssociationId=a["RouteTableAssociationId"])
                    except ClientError as exc:
                        if exc.response["Error"]["Code"] != "InvalidAssociationID.NotFound":
                            raise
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
                "Gateway.NotAttached", "InvalidInternetGatewayID.NotFound"):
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
