"""create-export-duplicate-name-rejected."""
from __future__ import annotations

import json
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-export-duplicate-name-rejected"
GROUP = "validation"
SERVICES = ["bcm-data-exports"]

_QUERY = "SELECT line_item_usage_start_date, line_item_usage_amount FROM COST_AND_USAGE_REPORT"
_TABLE_CONFIG = {"COST_AND_USAGE_REPORT": {"TIME_GRANULARITY": "DAILY"}}


def _drop_bucket(s3, bucket):
    """Empty and delete the delivery bucket; only NoSuchBucket means it is already gone."""
    try:
        listing = s3.list_objects_v2(Bucket=bucket)
        keys = [{"Key": o["Key"]} for o in listing.get("Contents", [])]
        if keys:
            errors = s3.delete_objects(Bucket=bucket, Delete={"Objects": keys}).get("Errors", [])
            if errors:
                raise RuntimeError(f"{len(errors)} object(s) survived DeleteObjects: {errors[:2]!r}")
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _delivery_bucket(ctx):
    """A bucket of the check's own that grants the export service PutObject from this account."""
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-dupname-").lower()
    extra = {}
    if ctx.region != "us-east-1":
        extra["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **extra)
    ctx.on_cleanup(lambda b=bucket: _drop_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    grant = {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "ExportDelivery",
            "Effect": "Allow",
            "Principal": {"Service": "bcm-data-exports.amazonaws.com"},
            "Action": "s3:PutObject",
            "Resource": f"arn:aws:s3:::{bucket}/*",
            "Condition": {
                "StringEquals": {"aws:SourceAccount": ctx.account},
                "ArnLike": {"aws:SourceArn": f"arn:aws:bcm-data-exports:*:{ctx.account}:export/*"},
            },
        }],
    }
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(grant))
    return bucket


def _definition(ctx, name, bucket, prefix):
    return {
        "Name": name,
        "DataQuery": {"QueryStatement": _QUERY, "TableConfigurations": _TABLE_CONFIG},
        "DestinationConfigurations": {"S3Destination": {
            "S3Bucket": bucket,
            "S3Prefix": prefix,
            "S3Region": ctx.region,
            "S3OutputConfigurations": {
                "OutputType": "CUSTOM", "Format": "TEXT_OR_CSV",
                "Compression": "GZIP", "Overwrite": "OVERWRITE_REPORT",
            },
        }},
        "RefreshCadence": {"Frequency": "SYNCHRONOUS"},
    }


def _forget_export(bdx, arn):
    try:
        bdx.delete_export(ExportArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _create(ctx, bdx, definition):
    arn = bdx.create_export(
        Export=definition, ResourceTags=[{"Key": "sim2real", "Value": CHECK}]
    )["ExportArn"]
    ctx.on_cleanup(lambda a=arn: _forget_export(bdx, a))
    shape = rf"arn:aws:bcm-data-exports:[a-z0-9-]*:{re.escape(ctx.account)}:export/.+"
    assert re.fullmatch(shape, arn), (
        f"CreateExport returned ExportArn {arn!r}, expected one matching {shape!r}"
    )
    return arn


def _refusal(ctx, bdx, definition):
    """(code, message) of a refused CreateExport; an accepted one is cleaned up and fails the check."""
    try:
        made = bdx.create_export(
            Export=definition, ResourceTags=[{"Key": "sim2real", "Value": CHECK}]
        )
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    ctx.on_cleanup(lambda a=made["ExportArn"]: _forget_export(bdx, a))
    raise AssertionError(f"CreateExport accepted a definition it should refuse: {made!r}")


def _arns_named(bdx, name):
    found, token = [], None
    while True:
        page = bdx.list_exports(**({"NextToken": token} if token else {}))
        found += [e["ExportArn"] for e in page["Exports"] if e["ExportName"] == name]
        token = page.get("NextToken")
        if not token:
            return found


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A second CreateExport reusing a live export's name is refused and adds nothing, and the name
    becomes usable again once the first export is deleted.

    Reference: https://docs.aws.amazon.com/cur/latest/userguide/dataexports-create-standard.html
    """
    bdx = ctx.client("bcm-data-exports")
    bucket = _delivery_bucket(ctx)
    name = ctx.unique_name("sim2real-dupname-")

    first = _create(ctx, bdx, _definition(ctx, name, bucket, "first"))
    assert bdx.get_export(ExportArn=first)["Export"]["Name"] == name, "first export lost its name"

    code, message = _refusal(ctx, bdx, _definition(ctx, name, bucket, "second"))
    assert (code, message) == ("ValidationException", "Cannot create duplicate export name."), (
        f"duplicate name answered {code!r} {message!r}"
    )
    holders = _arns_named(bdx, name)
    assert holders == [first], (
        f"after the refusal {len(holders)} export(s) carry the name, expected only the first"
    )
    kept = bdx.get_export(ExportArn=first)["Export"]
    prefix = kept["DestinationConfigurations"]["S3Destination"]["S3Prefix"]
    assert prefix == "first", f"the refused call changed the live export's prefix to {prefix!r}"

    bdx.delete_export(ExportArn=first)
    try:
        bdx.get_export(ExportArn=first)
    except ClientError as exc:
        gone = exc.response["Error"]["Code"]
    else:
        raise AssertionError("GetExport still answers for the deleted export")
    assert gone == "ResourceNotFoundException", f"deleted export read answered {gone!r}"

    second = _create(ctx, bdx, _definition(ctx, name, bucket, "second"))
    assert second != first, "the re-created export reused the deleted export's ARN"
    reborn = bdx.get_export(ExportArn=second)["Export"]
    got = (reborn["Name"], reborn["DestinationConfigurations"]["S3Destination"]["S3Prefix"])
    assert got == (name, "second"), f"re-created export reads back as {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
