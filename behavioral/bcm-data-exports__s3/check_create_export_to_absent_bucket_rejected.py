"""create-export-to-absent-bucket-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-export-to-absent-bucket-rejected"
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


def _own_names(bdx, wanted):
    found = set()
    for page in bdx.get_paginator("list_exports").paginate():
        found.update(e["ExportName"] for e in page.get("Exports", []) if e["ExportName"] in wanted)
    return found


def _make_bucket(ctx, s3, bucket):
    placement = {}
    if ctx.region != "us-east-1":
        placement["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **placement)
    ctx.on_cleanup(_teardown(lambda b=bucket: _drop_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})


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


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateExport naming a bucket that does not exist fails permission validation and creates no
    export; once that bucket exists with the delivery grant, the identical call is accepted.
    """
    bdx = ctx.client("bcm-data-exports")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-bdxabs-").lower()
    try:
        s3.head_bucket(Bucket=bucket)
    except ClientError as exc:
        probe = exc.response["Error"]["Code"]
    else:
        raise AssertionError(f"bucket {bucket!r} already exists before the check made it")
    assert probe == "404", f"HeadBucket on the unmade bucket answered {probe!r}"

    name = ctx.unique_name("sim2real-bdxabs-")
    try:
        accepted = bdx.create_export(
            Export=_definition(name, bucket, ctx.region),
            ResourceTags=[{"Key": "sim2real", "Value": CHECK}],
        )
    except ClientError as exc:
        refused = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        arn = accepted["ExportArn"]
        ctx.on_cleanup(_teardown(lambda a=arn: bdx.delete_export(ExportArn=a), "ResourceNotFoundException"))
        raise AssertionError(f"CreateExport accepted a bucket that does not exist: {accepted!r}")
    assert refused == _DENIED, (
        f"an absent bucket was refused with {refused!r}"
    )
    assert _own_names(bdx, {name}) == set(), f"the refused export {name!r} is listed"

    _make_bucket(ctx, s3, bucket)
    _grant(s3, bucket, ctx.account)
    arn = _admitted(lambda: bdx.create_export(
        Export=_definition(name, bucket, ctx.region),
        ResourceTags=[{"Key": "sim2real", "Value": CHECK}],
    ))["ExportArn"]
    ctx.on_cleanup(_teardown(lambda a=arn: bdx.delete_export(ExportArn=a), "ResourceNotFoundException"))
    _assert_export_arn(arn, ctx.account, name)
    dest = bdx.get_export(ExportArn=arn)["Export"]["DestinationConfigurations"]["S3Destination"]
    assert dest["S3Bucket"] == bucket, f"the accepted export reads back bucket {dest['S3Bucket']!r}"
    assert _listed(bdx, name), f"the accepted export {name!r} is not listed"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
