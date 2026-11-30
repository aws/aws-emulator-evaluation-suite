"""list-exports-single-item-pages-reach-every-own-export."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-exports-single-item-pages-reach-every-own-export"
GROUP = "pagination"
SERVICES = ["bcm-data-exports"]


def _tolerant(undo, *gone):
    """A cleanup running ``undo`` where only the resource's own not-found codes pass."""

    def inner() -> None:
        try:
            undo()
        except ClientError as err:
            if err.response["Error"]["Code"] not in gone:
                raise

    return inner


def _wipe_bucket(s3, bucket):
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for item in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"])
    s3.delete_bucket(Bucket=bucket)


def _retire(bdx, arn):
    """Delete the export and read until GetExport reports it gone."""
    bdx.delete_export(ExportArn=arn)
    for _ in range(20):
        try:
            bdx.get_export(ExportArn=arn)
        except ClientError as err:
            if err.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("GetExport still answered 40 s after DeleteExport")


def _walk(bdx):
    """Every page of ListExports at MaxResults=1, as a list of ARN lists."""
    pages, token = [], None
    for _ in range(60):
        req = {"MaxResults": 1}
        if token:
            req["NextToken"] = token
        answer = bdx.list_exports(**req)
        pages.append([e["ExportArn"] for e in answer["Exports"]])
        token = answer.get("NextToken")
        if not token:
            return pages
    raise AssertionError("ListExports kept issuing tokens past 60 single-item pages")


def _walk_until(bdx, test, what, budget_s=60.0):
    deadline = time.monotonic() + budget_s
    while True:
        pages = _walk(bdx)
        if test(pages):
            return pages
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: the last walk was {len(pages)} page(s) of sizes "
                                 f"{[len(p) for p in pages]!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Walking ListExports one item per page visits each of the caller's exports exactly once,
    and after one is deleted the walk still reaches the survivor but never the deleted one.
    """
    bdx = ctx.client("bcm-data-exports")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-bdxl-").lower()
    where = {}
    if ctx.region != "us-east-1":
        where["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_tolerant(lambda b=bucket: _wipe_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "bcm-data-exports.amazonaws.com"},
            "Action": "s3:PutObject",
            "Resource": f"arn:aws:s3:::{bucket}/*",
            "Condition": {
                # Export ARNs carry us-east-1 whatever Region the bucket is in.
                "ArnLike": {"aws:SourceArn": f"arn:aws:bcm-data-exports:us-east-1:{ctx.account}:export/*"},
                "StringEquals": {"aws:SourceAccount": ctx.account},
            },
        }],
    }))

    arns = []
    for lane in ("east", "west"):
        arn = bdx.create_export(
            Export={
                "Name": ctx.unique_name(f"sim2real-bdxl-{lane}-"),
                "DataQuery": {"QueryStatement": "SELECT line_item_product_code FROM COST_AND_USAGE_REPORT"},
                "DestinationConfigurations": {"S3Destination": {
                    "S3Bucket": bucket,
                    "S3Prefix": f"lanes/{lane}",
                    "S3Region": ctx.region,
                    "S3OutputConfigurations": {
                        "OutputType": "CUSTOM", "Format": "PARQUET",
                        "Compression": "PARQUET", "Overwrite": "OVERWRITE_REPORT",
                    },
                }},
                "RefreshCadence": {"Frequency": "SYNCHRONOUS"},
            },
            ResourceTags=[{"Key": "sim2real", "Value": CHECK}],
        )["ExportArn"]
        ctx.on_cleanup(_tolerant(lambda a=arn: _retire(bdx, a), "ResourceNotFoundException"))
        arns.append(arn)
    kept, dropped = arns

    pages = _walk_until(
        bdx, lambda ps: {kept, dropped} <= {a for p in ps for a in p}, "both new exports never listed"
    )
    oversized = [len(p) for p in pages if len(p) > 1]
    assert not oversized, f"MaxResults=1 pages held {oversized!r} items"
    flat = [a for p in pages for a in p]
    assert flat.count(kept) == 1 and flat.count(dropped) == 1, (
        f"the walk visited the two exports {flat.count(kept)} and {flat.count(dropped)} times"
    )
    assert len(pages) >= 2, f"two exports fit in {len(pages)} single-item page(s)"

    _retire(bdx, dropped)
    pages = _walk_until(
        bdx,
        lambda ps: dropped not in {a for p in ps for a in p},
        "the deleted export stayed listed",
    )
    flat = [a for p in pages for a in p]
    assert flat.count(kept) == 1, f"after the delete the survivor appeared {flat.count(kept)} times"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
