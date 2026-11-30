"""create-export-resource-id-column-without-include-resources-rejected."""
from __future__ import annotations

import json
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-export-resource-id-column-without-include-resources-rejected"
GROUP = "validation"
SERVICES = ["bcm-data-exports"]

_RESOURCE_QUERY = "SELECT line_item_resource_id, line_item_unblended_cost FROM COST_AND_USAGE_REPORT"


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
    bucket = ctx.unique_name("sim2real-resid-").lower()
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
            "S3Prefix": "resid",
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


def _config(include_resources):
    return {"COST_AND_USAGE_REPORT": {"INCLUDE_RESOURCES": include_resources, "TIME_GRANULARITY": "DAILY"}}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """line_item_resource_id exists only when INCLUDE_RESOURCES is TRUE: a CUR 2.0 query selecting
    it with the property FALSE is refused, and the same query with TRUE creates the export.

    Reference: https://docs.aws.amazon.com/cur/latest/userguide/table-dictionary-cur2.html
    """
    bdx = ctx.client("bcm-data-exports")
    bucket = _delivery_bucket(ctx)
    name = ctx.unique_name("sim2real-resid-")

    got = _refusal(ctx, bdx, _definition(ctx, name, bucket, _RESOURCE_QUERY, _config("FALSE")))
    assert got == ("ValidationException", (
        "The columns in the query provided are not a subset of the table "
        "COST_AND_USAGE_REPORT: [line_item_resource_id]"
    )), f"resource column without the property answered {got!r}"
    assert _arns_named(bdx, name) == [], "the refused definition still created an export"

    arn = _create(ctx, bdx, _definition(ctx, name, bucket, _RESOURCE_QUERY, _config("TRUE")))
    stored = bdx.get_export(ExportArn=arn)["Export"]["DataQuery"]
    assert stored["QueryStatement"] == _RESOURCE_QUERY, f"stored query is {stored['QueryStatement']!r}"
    flag = stored["TableConfigurations"]["COST_AND_USAGE_REPORT"]["INCLUDE_RESOURCES"]
    assert flag == "TRUE", f"stored INCLUDE_RESOURCES is {flag!r}"
    assert _arns_named(bdx, name) == [arn], "ListExports does not show exactly the accepted export"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
