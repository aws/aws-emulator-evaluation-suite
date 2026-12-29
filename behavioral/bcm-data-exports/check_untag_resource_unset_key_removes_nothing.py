"""untag-resource-unset-key-removes-nothing."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "untag-resource-unset-key-removes-nothing"
GROUP = "tagging"
SERVICES = ["bcm-data-exports"]


def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _empty_then_delete(s3, bucket):
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _delete_export_and_wait(bdx, arn):
    """DeleteExport, then read GetExport until it answers ResourceNotFoundException."""
    bdx.delete_export(ExportArn=arn)
    deadline = time.monotonic() + 60
    while True:
        try:
            bdx.get_export(ExportArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("the export still read back 60 s after DeleteExport")
        time.sleep(2)


def _own_bucket(ctx, s3):
    """A bucket whose policy lets Data Exports write for this account's exports only."""
    bucket = ctx.unique_name("sim2real-bdxuntag-").lower()
    placement = {}
    if ctx.region != "us-east-1":
        placement["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **placement)
    ctx.on_cleanup(_teardown(lambda b=bucket: _empty_then_delete(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "bcm-data-exports.amazonaws.com"},
            "Action": "s3:PutObject",
            "Resource": f"arn:aws:s3:::{bucket}/*",
            "Condition": {
                # Data Exports is served from us-east-1, so every export ARN names that Region.
                "ArnLike": {"aws:SourceArn": f"arn:aws:bcm-data-exports:us-east-1:{ctx.account}:export/*"},
                "StringEquals": {"aws:SourceAccount": ctx.account},
            },
        }],
    }))
    return bucket


def _tag_map(bdx, arn):
    """ListTagsForResource as (key -> value, number of entries listed)."""
    listed = bdx.list_tags_for_resource(ResourceArn=arn)["ResourceTags"]
    return {t["Key"]: t["Value"] for t in listed}, len(listed)


def _await_tags(bdx, arn, want):
    """Poll ListTagsForResource until it lists exactly ``want``; raise with the last read."""
    deadline = time.monotonic() + 60
    while True:
        got, count = _tag_map(bdx, arn)
        if got == want and count == len(want):
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"ListTagsForResource listed {got!r} ({count} entries), want {want!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UntagResource naming a key the export never carried succeeds and removes nothing; named
    beside a key it carries, only that key goes.
    """
    bdx = ctx.client("bcm-data-exports")
    s3 = ctx.client("s3")
    bucket = _own_bucket(ctx, s3)

    arn = bdx.create_export(
        Export={
            "Name": ctx.unique_name("sim2real-bdxuntag-"),
            "DataQuery": {"QueryStatement": "SELECT line_item_operation FROM COST_AND_USAGE_REPORT"},
            "DestinationConfigurations": {"S3Destination": {
                "S3Bucket": bucket,
                "S3Prefix": "untagged",
                "S3Region": ctx.region,
                "S3OutputConfigurations": {
                    "OutputType": "CUSTOM", "Format": "TEXT_OR_CSV",
                    "Compression": "GZIP", "Overwrite": "OVERWRITE_REPORT",
                },
            }},
            "RefreshCadence": {"Frequency": "SYNCHRONOUS"},
        },
        ResourceTags=[
            {"Key": "sim2real", "Value": CHECK},
            {"Key": "costcenter", "Value": "c-17"},
            {"Key": "tier", "Value": "gold"},
        ],
    )["ExportArn"]
    ctx.on_cleanup(_teardown(lambda a=arn: _delete_export_and_wait(bdx, a), "ResourceNotFoundException"))
    assert re.fullmatch(rf"arn:[^:]+:bcm-data-exports:us-east-1:{ctx.account}:export/.+", arn), (
        "CreateExport returned an ExportArn that is not an export ARN of this account in us-east-1"
    )

    held = {"sim2real": CHECK, "costcenter": "c-17", "tier": "gold"}
    _await_tags(bdx, arn, held)

    bdx.untag_resource(ResourceArn=arn, ResourceTagKeys=["never-set"])
    got, count = _tag_map(bdx, arn)
    assert (got, count) == (held, len(held)), (
        f"after untagging an unset key the export listed {got!r} ({count} entries), want {held!r}"
    )

    bdx.untag_resource(ResourceArn=arn, ResourceTagKeys=["tier", "also-never-set"])
    _await_tags(bdx, arn, {"sim2real": CHECK, "costcenter": "c-17"})

    # The removed key can be set again with a new value.
    bdx.tag_resource(ResourceArn=arn, ResourceTags=[{"Key": "tier", "Value": "silver"}])
    _await_tags(bdx, arn, {"sim2real": CHECK, "costcenter": "c-17", "tier": "silver"})


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
