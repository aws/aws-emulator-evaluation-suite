"""export-from-a-route-table-that-does-not-exist-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "export-from-a-route-table-that-does-not-exist-rejected"
GROUP = "route-export"
SERVICES = ["ec2", "s3"]

_ROUTE = "10.63.8.0/24"
# Well formed, and never created by anyone: route table ids are minted with random digits.
_ABSENT_TABLE = "tgw-rtb-00000000000000000"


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


def _read_export(ctx, s3, location: str, bucket: str, rtb_id: str) -> tuple[str, dict]:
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
    return key, json.loads(body)


def _error(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` raises; an unexpected success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the export to be refused, but it returned {result!r}")


def _keys(s3, bucket: str) -> set:
    return {
        obj["Key"]
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
        for obj in page.get("Contents", [])
    }


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane", "plane:data",
      "dp:api")
def run(ctx) -> None:
    """A route export naming a transit gateway route table that does not exist is refused and
    writes nothing to the bucket, while the same export of the check's own table writes its route.

    Reference: https://docs.aws.amazon.com/vpc/latest/tgw/tgw-export-route-tables.html
    """
    ec2 = ctx.client("ec2")
    s3 = ctx.client("s3")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    bucket = ctx.unique_name("sim2real-xsvc-rtrej-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": tag})

    name = ctx.unique_name("sim2real-xsvc-rtrej-")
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

    ec2.create_transit_gateway_route(
        DestinationCidrBlock=_ROUTE, TransitGatewayRouteTableId=rtb_id, Blackhole=True
    )
    _until(
        lambda: ec2.search_transit_gateway_routes(
            TransitGatewayRouteTableId=rtb_id,
            Filters=[{"Name": "route-search.exact-match", "Values": [_ROUTE]}],
        )["Routes"],
        budget_s=120, what="the static route being searchable",
    )

    got = _error(lambda: ec2.export_transit_gateway_routes(
        TransitGatewayRouteTableId=_ABSENT_TABLE, S3Bucket=bucket,
    ))
    code, message = got
    assert code == "InvalidRouteTableID.NotFound", f"exporting an unknown route table gave {got!r}"
    assert message == f"Transit Gateway Route Table {_ABSENT_TABLE} was deleted or does not exist.", (
        f"exporting an unknown route table said {message!r}"
    )

    location = ec2.export_transit_gateway_routes(
        TransitGatewayRouteTableId=rtb_id, S3Bucket=bucket,
    )["S3Location"]
    key, doc = _read_export(ctx, s3, location, bucket, rtb_id)
    rows = {(r.get("destinationCidrBlock"), r.get("state")) for r in doc.get("routes", [])}
    assert rows == {(_ROUTE, "blackhole")}, f"the own table's export listed {sorted(rows)!r}"

    keys = _keys(s3, bucket)
    assert keys == {key}, (
        f"the bucket holds {sorted(keys)!r}; only the accepted export {key!r} should be there"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
