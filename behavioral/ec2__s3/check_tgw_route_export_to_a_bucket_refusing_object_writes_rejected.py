"""tgw-route-export-to-a-bucket-refusing-object-writes-rejected."""
from __future__ import annotations

import json
import re
import time
from urllib.parse import urlparse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tgw-route-export-to-a-bucket-refusing-object-writes-rejected"
GROUP = "transit-gateway-route-export"
SERVICES = ["ec2", "s3"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises unless the code is not-found."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the export to be refused, but it succeeded: {result!r}")


def _tgw_state(ec2, tgw: str) -> str:
    found = ec2.describe_transit_gateways(TransitGatewayIds=[tgw])["TransitGateways"]
    return found[0]["State"] if found else "deleted"


def _until_state(ec2, tgw: str, want: str, budget_s: float) -> None:
    deadline = time.monotonic() + budget_s
    while True:
        state = _tgw_state(ec2, tgw)
        if state == want:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"transit gateway is {state!r}, not {want!r}, after {budget_s:.0f}s")
        time.sleep(2)


def _drop_tgw(ec2, tgw: str, budget_s: float) -> None:
    ec2.delete_transit_gateway(TransitGatewayId=tgw)
    _until_state(ec2, tgw, "deleted", budget_s)


def _keys(s3, bucket: str) -> list[str]:
    pages = s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
    return [o["Key"] for page in pages for o in page.get("Contents", [])]


def _empty_and_drop(s3, name: str) -> None:
    for key in _keys(s3, name):
        s3.delete_object(Bucket=name, Key=key)
    s3.delete_bucket_policy(Bucket=name)
    s3.delete_bucket(Bucket=name)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Exporting transit gateway routes into a bucket whose policy refuses object writes is
    refused and leaves the bucket empty, while the same export into an open twin bucket lands.

    Reference: https://docs.aws.amazon.com/vpc/latest/tgw/tgw-export-route-tables.html
    """
    ec2 = ctx.client("ec2")
    s3 = ctx.client("s3")
    tag = ctx.unique_name("sim2real-xsvc-tgwdeny-")
    left = ctx.time_left()
    left = 1200.0 if left is None else left
    wait_s = max(60.0, min(600.0, left / 3))

    buckets = {}
    for role in ("open", "closed"):
        name = ctx.unique_name(f"sim2real-xsvc-tgw{role}-").lower()
        # S3 refuses a LocationConstraint naming us-east-1, the one Region created without it.
        if ctx.region == "us-east-1":
            s3.create_bucket(Bucket=name)
        else:
            s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": ctx.region})
        ctx.on_cleanup(_teardown(lambda b=name: _empty_and_drop(s3, b), "NoSuchBucket"))
        s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": tag}]})
        buckets[role] = name
    closed = buckets["closed"]
    s3.put_bucket_policy(
        Bucket=closed,
        Policy=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Sid": "RefuseObjectWrites",
                "Effect": "Deny",
                "Principal": "*",
                "Action": "s3:PutObject",
                "Resource": f"arn:aws:s3:::{closed}/*",
            }],
        }),
    )

    tgw = ec2.create_transit_gateway(
        Description=tag,
        TagSpecifications=[{"ResourceType": "transit-gateway", "Tags": [{"Key": "sim2real", "Value": tag}]}],
    )["TransitGateway"]["TransitGatewayId"]
    ctx.on_cleanup(_teardown(lambda t=tgw: _drop_tgw(ec2, t, wait_s), "InvalidTransitGatewayID.NotFound"))
    assert re.fullmatch(r"tgw-[0-9a-f]+", tgw), f"CreateTransitGateway returned id {tgw!r}"
    _until_state(ec2, tgw, "available", wait_s)
    rtb = ec2.describe_transit_gateways(TransitGatewayIds=[tgw])["TransitGateways"][0]["Options"][
        "AssociationDefaultRouteTableId"
    ]
    assert re.fullmatch(r"tgw-rtb-[0-9a-f]+", rtb), f"default route table id {rtb!r}"

    loc = ec2.export_transit_gateway_routes(TransitGatewayRouteTableId=rtb, S3Bucket=buckets["open"])["S3Location"]
    parsed = urlparse(loc)
    assert parsed.scheme == "s3" and parsed.netloc == buckets["open"], f"S3Location {loc!r}"
    landed = json.loads(s3.get_object(Bucket=buckets["open"], Key=parsed.path.lstrip("/"))["Body"].read())
    assert landed.get("routes") == [], f"export of an empty table holds routes {landed.get('routes')!r}"

    caller = ctx.client("sts").get_caller_identity()["Arn"]
    code, msg = _refusal(lambda: ec2.export_transit_gateway_routes(TransitGatewayRouteTableId=rtb, S3Bucket=closed))
    # The object name ends in the export's own timestamp, which no API returns for a refused export.
    head = (
        f"Cannot perform s3::PutObject to bucket {closed}: User: {caller} is not authorized to perform: "
        f's3:PutObject on resource: "arn:aws:s3:::{closed}/VPCTransitGateway/TransitGatewayRouteTables/'
        f"{ctx.account}_{ctx.region}_{rtb}_"
    )
    tail = '.json" with an explicit deny in a resource-based policy'
    assert code == "InaccessibleStorageLocation" and msg.startswith(head) and msg.endswith(tail), (
        f"export into the write-refusing bucket answered {(code, msg)!r}"
    )
    assert _keys(s3, closed) == [], "the refused export left an object in the bucket"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
