"""create-export-policy-scoped-to-prefix-only-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-export-policy-scoped-to-prefix-only-rejected"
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


def _grant(s3, bucket, account, resource):
    """Allow the export service principal to put objects matching ``resource`` only."""
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "bcm-data-exports.amazonaws.com"},
            "Action": "s3:PutObject",
            "Resource": resource,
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


def _validation_keys(ctx, s3, bucket):
    """The bucket's keys once the export service's permission-validation write has landed."""
    left = ctx.time_left()
    cap = 120.0 if left is None else max(5.0, min(120.0, left - 60.0))
    deadline = time.monotonic() + cap
    while True:
        keys = [o["Key"] for o in s3.list_objects_v2(Bucket=bucket).get("Contents", [])]
        if keys or time.monotonic() > deadline:
            return keys
        time.sleep(2)


def _assert_export_arn(arn, account, name):
    """Export ARNs are issued in us-east-1 as export/<name>-<id>, whatever the bucket's Region."""
    shape = rf"arn:[^:]+:bcm-data-exports:us-east-1:{account}:export/{re.escape(name)}-[0-9a-f-]+"
    assert re.fullmatch(shape, arn), (
        f"the export ARN ({len(arn)} chars) does not have the form export/<name>-<id> in us-east-1"
    )


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A bucket policy granting PutObject only under the export's own S3Prefix fails CreateExport's
    permission validation, which writes at the bucket root; granting bucket/* admits the same call.
    """
    bdx = ctx.client("bcm-data-exports")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-bdxpfx-").lower()
    placement = {}
    if ctx.region != "us-east-1":
        placement["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **placement)
    ctx.on_cleanup(_teardown(lambda b=bucket: _drop_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    _grant(s3, bucket, ctx.account, f"arn:aws:s3:::{bucket}/deliveries/*")

    name = ctx.unique_name("sim2real-bdxpfx-")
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
        raise AssertionError(f"CreateExport accepted a prefix-only grant: {accepted!r}")
    assert refused == _DENIED, (
        f"a prefix-only grant was refused with {refused!r}"
    )
    assert _own_names(bdx, {name}) == set(), f"the refused export {name!r} is listed"
    root = s3.list_objects_v2(Bucket=bucket).get("Contents", [])
    assert root == [], f"the refused call left objects: {[o['Key'] for o in root]!r}"

    _grant(s3, bucket, ctx.account, f"arn:aws:s3:::{bucket}/*")
    arn = _admitted(lambda: bdx.create_export(
        Export=_definition(name, bucket, ctx.region),
        ResourceTags=[{"Key": "sim2real", "Value": CHECK}],
    ))["ExportArn"]
    ctx.on_cleanup(_teardown(lambda a=arn: bdx.delete_export(ExportArn=a), "ResourceNotFoundException"))
    _assert_export_arn(arn, ctx.account, name)
    got = bdx.get_export(ExportArn=arn)["Export"]
    assert got["Name"] == name, f"the widened grant's export reads back as {got['Name']!r}"
    assert _listed(bdx, name), f"the accepted export {name!r} is not listed"
    written = _validation_keys(ctx, s3, bucket)
    assert written == ["aws-programmatic-access-test-object"], (
        f"after the widened grant the bucket root holds {written!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
