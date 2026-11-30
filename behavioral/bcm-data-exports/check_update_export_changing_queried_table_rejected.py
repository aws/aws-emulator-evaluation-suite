"""update-export-changing-queried-table-rejected."""
from __future__ import annotations

import json
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-export-changing-queried-table-rejected"
GROUP = "validation"
SERVICES = ["bcm-data-exports"]

_CUR = "COST_AND_USAGE_REPORT"
_CUR_QUERY = f"SELECT line_item_usage_start_date, line_item_unblended_cost FROM {_CUR}"
_CUR_CONFIG = {_CUR: {"TIME_GRANULARITY": "MONTHLY"}}
_FOCUS = "FOCUS_1_0_AWS"
_FOCUS_QUERY = f"SELECT BilledCost, ChargePeriodStart FROM {_FOCUS}"
_FOCUS_CONFIG = {_FOCUS: {}}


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
    bucket = ctx.unique_name("sim2real-tblswap-").lower()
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
            "S3Prefix": "tblswap",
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


def _update_refusal(bdx, arn, definition):
    """(code, message) of a refused UpdateExport; an accepted update fails the check."""
    try:
        done = bdx.update_export(ExportArn=arn, Export=definition)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"UpdateExport accepted a query against another table: {done!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateExport may rewrite an export's SQL but not the table it selects FROM: moving a CUR 2.0
    export onto the FOCUS table is refused and leaves it intact, while a FOCUS export is legal.

    Reference: https://docs.aws.amazon.com/cur/latest/userguide/dataexports-data-query.html
    """
    bdx = ctx.client("bcm-data-exports")
    bucket = _delivery_bucket(ctx)
    name = ctx.unique_name("sim2real-tblswap-")
    arn = _create(ctx, bdx, _definition(ctx, name, bucket, _CUR_QUERY, _CUR_CONFIG))

    # Twin: the FOCUS query is accepted on an export of its own, so only the table change is refused.
    twin = ctx.unique_name("sim2real-tblswap-focus-")
    twin_arn = _create(ctx, bdx, _definition(ctx, twin, bucket, _FOCUS_QUERY, _FOCUS_CONFIG))
    twin_query = bdx.get_export(ExportArn=twin_arn)["Export"]["DataQuery"]["QueryStatement"]
    assert twin_query == _FOCUS_QUERY, f"FOCUS export reads back query {twin_query!r}"

    got = _update_refusal(bdx, arn, _definition(ctx, name, bucket, _FOCUS_QUERY, _FOCUS_CONFIG))
    assert got == ("ValidationException", "'TableName' may not change after creation"), f"table change answered {got!r}"
    held = bdx.get_export(ExportArn=arn)["Export"]["DataQuery"]
    assert held["QueryStatement"] == _CUR_QUERY, (
        f"the refused update still changed the query to {held['QueryStatement']!r}"
    )
    assert list(held["TableConfigurations"]) == [_CUR], (
        f"the refused update changed the configured tables to {sorted(held['TableConfigurations'])!r}"
    )

    narrower = f"SELECT line_item_unblended_cost FROM {_CUR}"
    bdx.update_export(ExportArn=arn, Export=_definition(ctx, name, bucket, narrower, _CUR_CONFIG))
    now = bdx.get_export(ExportArn=arn)["Export"]["DataQuery"]["QueryStatement"]
    assert now == narrower, f"a same-table query rewrite reads back as {now!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
