"""create-export-s3-region-other-than-bucket-region-still-writes-bucket."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-export-s3-region-other-than-bucket-region-still-writes-bucket"
GROUP = "delivery"
SERVICES = ["bcm-data-exports", "s3"]

_DENIED = ("ValidationException", "S3 bucket permission validation failed")


def _teardown(undo, *not_found):
    """Run ``undo``; only the resource's own not-found codes mean it is already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_bucket(s3, bucket):
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": keys}).get("Errors", [])
            if failed:
                raise AssertionError(f"DeleteObjects refused {len(failed)} key(s): {failed[:2]!r}")
    s3.delete_bucket(Bucket=bucket)


def _grant(s3, bucket, account):
    """Allow the export service principal to put any object in the bucket."""
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "bcm-data-exports.amazonaws.com"},
            "Action": "s3:PutObject",
            "Resource": f"arn:aws:s3:::{bucket}/*",
            "Condition": {
                # Export ARNs are issued in us-east-1 whatever Region the bucket is in.
                "ArnLike": {"aws:SourceArn": f"arn:aws:bcm-data-exports:us-east-1:{account}:export/*"},
                "StringEquals": {"aws:SourceAccount": account},
            },
        }],
    }))


def _definition(name, bucket, region):
    return {
        "Name": name,
        "DataQuery": {"QueryStatement": "SELECT identity_line_item_id FROM COST_AND_USAGE_REPORT"},
        "DestinationConfigurations": {
            "S3Destination": {
                "S3Bucket": bucket,
                "S3Prefix": "deliveries",
                "S3Region": region,
                "S3OutputConfigurations": {
                    "OutputType": "CUSTOM",
                    "Format": "TEXT_OR_CSV",
                    "Compression": "GZIP",
                    "Overwrite": "OVERWRITE_REPORT",
                },
            }
        },
        "RefreshCadence": {"Frequency": "SYNCHRONOUS"},
    }


def _root_keys(s3, bucket):
    return [o["Key"] for o in s3.list_objects_v2(Bucket=bucket).get("Contents", [])]


def _own_names(bdx, wanted):
    found = set()
    for page in bdx.get_paginator("list_exports").paginate():
        found.update(e["ExportName"] for e in page.get("Exports", []) if e["ExportName"] in wanted)
    return found


def _admitted(call):
    """``call()``, retried a few times while a just-written bucket policy has not reached the service."""
    for attempt in range(6):
        try:
            return call()
        except ClientError as exc:
            err = exc.response["Error"]
            if attempt == 5 or (err["Code"], err.get("Message")) != _DENIED:
                raise
        time.sleep(min(2 ** attempt, 8))


def _listed(bdx, name):
    """Whether ListExports shows ``name``, re-read a few times for a just-created export."""
    for _ in range(5):
        if _own_names(bdx, {name}) == {name}:
            return True
        time.sleep(2)
    return False


def _assert_export_arn(arn, account, name):
    """Export ARNs are issued in us-east-1 as export/<name>-<id>, whatever the bucket's Region."""
    shape = rf"arn:[^:]+:bcm-data-exports:us-east-1:{account}:export/{re.escape(name)}-[0-9a-f-]+"
    assert re.fullmatch(shape, arn), (
        f"the export ARN ({len(arn)} chars) does not have the form export/<name>-<id> in us-east-1"
    )


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateExport with an S3Region other than the bucket's own is accepted and read back as sent,
    and its permission-validation object still lands in the named bucket.
    """
    bdx = ctx.client("bcm-data-exports")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-bdxreg-").lower()
    placement = {}
    if ctx.region != "us-east-1":
        placement["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **placement)
    ctx.on_cleanup(_teardown(lambda b=bucket: _drop_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    _grant(s3, bucket, ctx.account)
    located = s3.get_bucket_location(Bucket=bucket)["LocationConstraint"] or "us-east-1"
    assert located == ctx.region, f"the bucket reports Region {located!r}, created in {ctx.region!r}"
    assert _root_keys(s3, bucket) == [], f"a new bucket already held {_root_keys(s3, bucket)!r}"

    # Any standard commercial Region but the bucket's own.
    elsewhere = "eu-west-1" if ctx.region != "eu-west-1" else "eu-central-1"
    name = ctx.unique_name("sim2real-bdxreg-")
    arn = _admitted(lambda: bdx.create_export(
        Export=_definition(name, bucket, elsewhere),
        ResourceTags=[{"Key": "sim2real", "Value": CHECK}],
    ))["ExportArn"]
    ctx.on_cleanup(_teardown(lambda a=arn: bdx.delete_export(ExportArn=a), "ResourceNotFoundException"))
    _assert_export_arn(arn, ctx.account, name)

    read = bdx.get_export(ExportArn=arn)
    dest = read["Export"]["DestinationConfigurations"]["S3Destination"]
    assert (dest["S3Bucket"], dest["S3Region"]) == (bucket, elsewhere), (
        f"the export reads back bucket/Region {(dest['S3Bucket'], dest['S3Region'])!r}"
    )
    assert read["ExportStatus"]["StatusCode"] == "HEALTHY", f"export status {read['ExportStatus']!r}"
    assert _listed(bdx, name), f"the accepted export {name!r} is not listed"

    left = ctx.time_left()
    cap = 120.0 if left is None else max(5.0, min(120.0, left - 60.0))
    deadline = time.monotonic() + cap
    while not _root_keys(s3, bucket):
        if time.monotonic() > deadline:
            raise AssertionError(f"no object reached the {located} bucket within {cap:.0f}s")
        time.sleep(2)
    keys = _root_keys(s3, bucket)
    assert keys == ["aws-programmatic-access-test-object"], f"the bucket holds {keys!r}"
    body = s3.get_object(Bucket=bucket, Key=keys[0])["Body"].read()
    assert body == b"test", f"the validation object holds {body!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
