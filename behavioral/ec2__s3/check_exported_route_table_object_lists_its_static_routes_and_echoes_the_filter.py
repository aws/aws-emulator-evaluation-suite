"""exported-route-table-object-lists-its-static-routes-and-echoes-the-filter."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "exported-route-table-object-lists-its-static-routes-and-echoes-the-filter"
GROUP = "route-export"
SERVICES = ["ec2", "s3"]

_WIDE = "10.61.0.0/16"
_NARROW = "10.62.4.0/24"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until(read, *, budget_s: float, what: str):
    """Poll ``read()`` until it returns something truthy, raising after ``budget_s``."""
    deadline = time.monotonic() + budget_s
    delay = 1.0
    while True:
        value = read()
        if value:
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s")
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)


def _cap(ctx, wanted: float) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 120.0))


def _tgw_state(ec2, tgw_id: str) -> str:
    return ec2.describe_transit_gateways(TransitGatewayIds=[tgw_id])["TransitGateways"][0]["State"]


def _rtb_state(ec2, rtb_id: str) -> str:
    try:
        tables = ec2.describe_transit_gateway_route_tables(
            TransitGatewayRouteTableIds=[rtb_id]
        )["TransitGatewayRouteTables"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidRouteTableID.NotFound":
            return "deleted"
        raise
    return tables[0]["State"] if tables else "deleted"


def _delete_rtb(ec2, rtb_id: str) -> None:
    ec2.delete_transit_gateway_route_table(TransitGatewayRouteTableId=rtb_id)
    _until(lambda: _rtb_state(ec2, rtb_id) == "deleted", budget_s=300, what="route table deletion")


def _delete_tgw(ec2, tgw_id: str) -> None:
    ec2.delete_transit_gateway(TransitGatewayId=tgw_id)
    _until(lambda: _tgw_state(ec2, tgw_id) == "deleted", budget_s=480, what="transit gateway deletion")


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _make_bucket(ctx, s3, tag: list) -> str:
    bucket = ctx.unique_name("sim2real-xsvc-rtexp-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda b=bucket: _empty_and_delete_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": tag})
    return bucket


def _read_export(ctx, s3, location: str, bucket: str, rtb_id: str) -> dict:
    """Match S3Location in full against the documented object name, then read the object."""
    want = (
        rf"s3://{re.escape(bucket)}/VPCTransitGateway/TransitGatewayRouteTables/"
        rf"{ctx.account}_{re.escape(ctx.region)}_{re.escape(rtb_id)}_"
        r"\d{4}-\d{2}-\d{2}T\d{2}-\d{2}-\d{2}\.json"
    )
    assert re.fullmatch(want, location), (
        f"S3Location {location!r} is not s3://<bucket>/VPCTransitGateway/"
        "TransitGatewayRouteTables/<account>_<region>_<route table id>_<timestamp>.json"
    )
    key = location[len(f"s3://{bucket}/"):]

    def _get():
        try:
            return s3.get_object(Bucket=bucket, Key=key)["Body"].read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NoSuchKey":
                return None
            raise

    body = _until(_get, budget_s=120, what=f"the exported object {key!r}")
    return json.loads(body)


def _route_rows(doc: dict) -> set:
    return {
        (r.get("destinationCidrBlock"), r.get("type"), r.get("state"))
        for r in doc.get("routes", [])
    }


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "plane:data",
      "dp:api")
def run(ctx) -> None:
    """Exporting a transit gateway route table writes a JSON object to the named bucket whose
    routes are the table's static routes, and a filtered export holds only the matching route
    and records the filter it was asked for.

    Reference: https://docs.aws.amazon.com/vpc/latest/tgw/tgw-export-route-tables.html
    """
    ec2 = ctx.client("ec2")
    s3 = ctx.client("s3")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    # Export object names carry a timestamp, so each export gets a bucket of its own.
    bucket = _make_bucket(ctx, s3, tag)
    narrow_bucket = _make_bucket(ctx, s3, tag)

    name = ctx.unique_name("sim2real-xsvc-rtexp-")
    tgw_id = ec2.create_transit_gateway(
        Description=name,
        Options={"DefaultRouteTableAssociation": "disable",
                 "DefaultRouteTablePropagation": "disable"},
        TagSpecifications=[{"ResourceType": "transit-gateway",
                            "Tags": tag + [{"Key": "Name", "Value": name}]}],
    )["TransitGateway"]["TransitGatewayId"]
    ctx.on_cleanup(_teardown(lambda t=tgw_id: _delete_tgw(ec2, t),
                             "InvalidTransitGatewayID.NotFound"))
    assert re.fullmatch(r"tgw-[0-9a-f]{8,17}", tgw_id), (
        f"transit gateway id {tgw_id!r} is not tgw- and 8 to 17 hex digits"
    )
    _until(lambda: _tgw_state(ec2, tgw_id) == "available", budget_s=_cap(ctx, 600),
           what="transit gateway becoming available")

    rtb_id = ec2.create_transit_gateway_route_table(
        TransitGatewayId=tgw_id,
        TagSpecifications=[{"ResourceType": "transit-gateway-route-table", "Tags": tag}],
    )["TransitGatewayRouteTable"]["TransitGatewayRouteTableId"]
    ctx.on_cleanup(_teardown(lambda r=rtb_id: _delete_rtb(ec2, r), "InvalidRouteTableID.NotFound"))
    assert re.fullmatch(r"tgw-rtb-[0-9a-f]{8,17}", rtb_id), (
        f"route table id {rtb_id!r} is not tgw-rtb- and 8 to 17 hex digits"
    )
    _until(lambda: _rtb_state(ec2, rtb_id) == "available", budget_s=_cap(ctx, 300),
           what="route table becoming available")

    for cidr in (_WIDE, _NARROW):
        ec2.create_transit_gateway_route(
            DestinationCidrBlock=cidr, TransitGatewayRouteTableId=rtb_id, Blackhole=True
        )

    def _routes_listed():
        found = ec2.search_transit_gateway_routes(
            TransitGatewayRouteTableId=rtb_id,
            Filters=[{"Name": "type", "Values": ["static"]}],
        )["Routes"]
        return {r["DestinationCidrBlock"] for r in found} == {_WIDE, _NARROW}

    _until(_routes_listed, budget_s=120, what="both static routes being searchable")

    full_location = ec2.export_transit_gateway_routes(
        TransitGatewayRouteTableId=rtb_id, S3Bucket=bucket
    )["S3Location"]
    full = _read_export(ctx, s3, full_location, bucket, rtb_id)
    rows = _route_rows(full)
    assert rows == {(_WIDE, "static", "blackhole"), (_NARROW, "static", "blackhole")}, (
        f"unfiltered export listed routes {sorted(rows)!r}"
    )

    narrow_filter = [{"Name": "route-search.exact-match", "Values": [_NARROW]}]
    narrow_location = ec2.export_transit_gateway_routes(
        TransitGatewayRouteTableId=rtb_id, S3Bucket=narrow_bucket, Filters=narrow_filter
    )["S3Location"]
    narrow = _read_export(ctx, s3, narrow_location, narrow_bucket, rtb_id)
    narrow_rows = _route_rows(narrow)
    assert narrow_rows == {(_NARROW, "static", "blackhole")}, (
        f"export filtered on {_NARROW} listed routes {sorted(narrow_rows)!r}"
    )
    echoed = [(f.get("name"), f.get("values")) for f in narrow.get("filter", [])]
    assert echoed == [("route-search.exact-match", [_NARROW])], (
        f"filtered export recorded filter {narrow.get('filter')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
