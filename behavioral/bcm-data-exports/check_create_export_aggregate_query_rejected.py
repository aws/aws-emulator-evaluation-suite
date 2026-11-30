"""create-export-aggregate-query-rejected."""
from __future__ import annotations

import json
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-export-aggregate-query-rejected"
GROUP = "validation"
SERVICES = ["bcm-data-exports"]

_CONFIG = {"COST_AND_USAGE_REPORT": {"TIME_GRANULARITY": "MONTHLY"}}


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
    bucket = ctx.unique_name("sim2real-aggq-").lower()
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


def _definition(ctx, name, bucket, query, table_config):
    return {
        "Name": name,
        "DataQuery": {"QueryStatement": query, "TableConfigurations": table_config},
        "DestinationConfigurations": {"S3Destination": {
            "S3Bucket": bucket,
            "S3Prefix": "aggq",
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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A CreateExport query that applies SUM to a CUR 2.0 column is refused and creates nothing,
    while the same query selecting the bare column is accepted and stored as sent.

    Reference: https://docs.aws.amazon.com/cur/latest/userguide/dataexports-processing.html
    """
    bdx = ctx.client("bcm-data-exports")
    bucket = _delivery_bucket(ctx)
    name = ctx.unique_name("sim2real-aggq-")

    summed = "SELECT SUM(line_item_unblended_cost) FROM COST_AND_USAGE_REPORT"
    got = _refusal(ctx, bdx, _definition(ctx, name, bucket, summed, _CONFIG))
    assert got == ("ValidationException", "Invalid QueryStatement"), f"aggregate query answered {got!r}"
    assert _arns_named(bdx, name) == [], "the refused aggregate query still created an export"

    plain = "SELECT line_item_unblended_cost FROM COST_AND_USAGE_REPORT"
    arn = _create(ctx, bdx, _definition(ctx, name, bucket, plain, _CONFIG))
    stored = bdx.get_export(ExportArn=arn)["Export"]["DataQuery"]["QueryStatement"]
    assert stored == plain, f"accepted export stores query {stored!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
