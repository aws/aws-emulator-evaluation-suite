"""tag-resource-key-over-128-characters-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-resource-key-over-128-characters-rejected"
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
    bucket = ctx.unique_name("sim2real-bdxlong-").lower()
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


def _refusal(call):
    """(code, message, HTTP status) of the ClientError ``call`` raises; a success raises."""
    try:
        answer = call()
    except ClientError as exc:
        return (
            exc.response["Error"]["Code"],
            exc.response["Error"].get("Message", ""),
            exc.response["ResponseMetadata"]["HTTPStatusCode"],
        )
    raise AssertionError(f"TagResource accepted a 129-character key and answered {answer!r}")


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


# The model bounds a tag key at 128 characters.
_KEY_LIMIT = 128


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """TagResource refuses a tag key one character over 128 with a 400 ValidationException and
    applies no tag of that request, while the same request with a 128-character key is applied.
    """
    bdx = ctx.client("bcm-data-exports")
    s3 = ctx.client("s3")
    bucket = _own_bucket(ctx, s3)

    arn = bdx.create_export(
        Export={
            "Name": ctx.unique_name("sim2real-bdxlong-"),
            "DataQuery": {"QueryStatement": "SELECT line_item_line_item_type FROM COST_AND_USAGE_REPORT"},
            "DestinationConfigurations": {"S3Destination": {
                "S3Bucket": bucket,
                "S3Prefix": "bounded",
                "S3Region": ctx.region,
                "S3OutputConfigurations": {
                    "OutputType": "CUSTOM", "Format": "TEXT_OR_CSV",
                    "Compression": "GZIP", "Overwrite": "OVERWRITE_REPORT",
                },
            }},
            "RefreshCadence": {"Frequency": "SYNCHRONOUS"},
        },
        ResourceTags=[{"Key": "sim2real", "Value": CHECK}],
    )["ExportArn"]
    ctx.on_cleanup(_teardown(lambda a=arn: _delete_export_and_wait(bdx, a), "ResourceNotFoundException"))
    assert re.fullmatch(rf"arn:[^:]+:bcm-data-exports:us-east-1:{ctx.account}:export/.+", arn), (
        "CreateExport returned an ExportArn that is not an export ARN of this account in us-east-1"
    )
    _await_tags(bdx, arn, {"sim2real": CHECK})

    too_long = "k" * (_KEY_LIMIT + 1)
    batch = [{"Key": "region-team", "Value": "west"}, {"Key": too_long, "Value": "over"}]
    got = _refusal(lambda: bdx.tag_resource(ResourceArn=arn, ResourceTags=batch))
    # The refusal names the offending entry by its 1-based position in ResourceTags.
    where = f"resourceTags.{len(batch)}.member.key"
    expected = (
        "ValidationException",
        f"1 validation error detected: Value at '{where}' failed to satisfy constraint: "
        f"Member must have length less than or equal to {_KEY_LIMIT}",
        400,
    )
    assert got == expected, f"a {len(too_long)}-character key gave {got!r}, expected {expected!r}"

    tags_now, count = _tag_map(bdx, arn)
    assert (tags_now, count) == ({"sim2real": CHECK}, 1), (
        f"after the refused request the export listed {tags_now!r} ({count} entries)"
    )

    at_limit = "k" * _KEY_LIMIT
    bdx.tag_resource(
        ResourceArn=arn,
        ResourceTags=[{"Key": "region-team", "Value": "west"}, {"Key": at_limit, "Value": "edge"}],
    )
    _await_tags(bdx, arn, {"sim2real": CHECK, "region-team": "west", at_limit: "edge"})


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
