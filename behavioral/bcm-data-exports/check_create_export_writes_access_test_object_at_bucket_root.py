"""create-export-writes-access-test-object-at-bucket-root."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-export-writes-access-test-object-at-bucket-root"
GROUP = "delivery"
SERVICES = ["bcm-data-exports"]

_PROBE_KEY = "aws-programmatic-access-test-object"


def _guard(undo, *gone):
    """A cleanup running ``undo`` that tolerates only the resource's own not-found codes."""

    def inner() -> None:
        try:
            undo()
        except ClientError as err:
            if err.response["Error"]["Code"] not in gone:
                raise

    return inner


def _keys(s3, bucket):
    return sorted(
        item["Key"]
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
        for item in page.get("Contents", [])
    )


def _clear_and_remove(s3, bucket):
    for key in _keys(s3, bucket):
        s3.delete_object(Bucket=bucket, Key=key)
    s3.delete_bucket(Bucket=bucket)


def _remove_export(bdx, arn):
    bdx.delete_export(ExportArn=arn)
    for _ in range(20):
        try:
            bdx.get_export(ExportArn=arn)
        except ClientError as err:
            if err.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("the export was still readable 40 s after DeleteExport")


def _until_keys(s3, bucket, want, budget_s=60.0):
    """Poll the bucket listing until it equals ``want``; raise with the last listing."""
    deadline = time.monotonic() + budget_s
    while True:
        seen = _keys(s3, bucket)
        if seen == want:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"bucket keys stayed {seen!r}, expected {want!r} within {budget_s} s")
        time.sleep(2)


def _export_spec(name, bucket, prefix, region):
    return {
        "Name": name,
        "DataQuery": {"QueryStatement": "SELECT line_item_usage_start_date FROM COST_AND_USAGE_REPORT"},
        "DestinationConfigurations": {"S3Destination": {
            "S3Bucket": bucket,
            "S3Prefix": prefix,
            "S3Region": region,
            "S3OutputConfigurations": {
                "OutputType": "CUSTOM", "Format": "TEXT_OR_CSV",
                "Compression": "GZIP", "Overwrite": "CREATE_NEW_REPORT",
            },
        }},
        "RefreshCadence": {"Frequency": "SYNCHRONOUS"},
    }


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateExport proves write access by putting a 4-byte "test" object at the bucket root,
    outside the export's S3Prefix, and UpdateExport to the same bucket writes it again.
    """
    bdx = ctx.client("bcm-data-exports")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-bdxw-").lower()
    where = {}
    if ctx.region != "us-east-1":
        where["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_guard(lambda b=bucket: _clear_and_remove(s3, b), "NoSuchBucket"))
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
    assert _keys(s3, bucket) == [], f"a new bucket already held {_keys(s3, bucket)!r}"

    name = ctx.unique_name("sim2real-bdxw-")
    arn = bdx.create_export(
        Export=_export_spec(name, bucket, "cur/daily", ctx.region),
        ResourceTags=[{"Key": "sim2real", "Value": CHECK}],
    )["ExportArn"]
    ctx.on_cleanup(_guard(lambda a=arn: _remove_export(bdx, a), "ResourceNotFoundException"))

    _until_keys(s3, bucket, [_PROBE_KEY])
    body = s3.get_object(Bucket=bucket, Key=_PROBE_KEY)["Body"].read()
    assert body == b"test", f"the access-test object held {body!r}, expected b'test'"

    s3.delete_object(Bucket=bucket, Key=_PROBE_KEY)
    _until_keys(s3, bucket, [])

    # UpdateExport replaces the whole definition, so resend what GetExport reports with a new prefix.
    current = bdx.get_export(ExportArn=arn)["Export"]
    current.pop("ExportArn", None)
    current["DestinationConfigurations"]["S3Destination"]["S3Prefix"] = "cur/moved"
    bdx.update_export(ExportArn=arn, Export=current)
    moved = bdx.get_export(ExportArn=arn)["Export"]["DestinationConfigurations"]["S3Destination"]
    assert moved["S3Prefix"] == "cur/moved", f"UpdateExport left S3Prefix {moved['S3Prefix']!r}"
    _until_keys(s3, bucket, [_PROBE_KEY])
    rewritten = s3.get_object(Bucket=bucket, Key=_PROBE_KEY)["Body"].read()
    assert rewritten == b"test", f"after UpdateExport the access-test object held {rewritten!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
