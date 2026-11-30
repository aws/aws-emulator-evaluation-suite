"""list-executions-unissued-next-token-rejected."""
from __future__ import annotations

import base64
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-executions-unissued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["bcm-data-exports"]

# Base64 of b"sim2real-unissued": shaped like a page token, never handed out by the service.
_FOREIGN_TOKEN = base64.b64encode(b"sim2real-unissued").decode()


def _swallow(*gone):
    """Wrap a delete so only the resource's own not-found codes count as already deleted."""

    def wrap(undo):
        def inner() -> None:
            try:
                undo()
            except ClientError as err:
                if err.response["Error"]["Code"] not in gone:
                    raise

        return inner

    return wrap


def _drop_bucket(s3, bucket):
    """Remove every object the service wrote into the bucket, then the bucket."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for item in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"])
    s3.delete_bucket(Bucket=bucket)


def _drop_export(bdx, arn):
    """Delete the export and read until GetExport no longer finds it."""
    bdx.delete_export(ExportArn=arn)
    for _ in range(20):
        try:
            bdx.get_export(ExportArn=arn)
        except ClientError as err:
            if err.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("GetExport still found the export 40 s after DeleteExport")


def _delivery_bucket(ctx, s3):
    """A bucket of the check's own whose policy lets Data Exports deliver for this account only."""
    bucket = ctx.unique_name("sim2real-bdxe-").lower()
    where = {}
    if ctx.region != "us-east-1":
        where["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_swallow("NoSuchBucket")(lambda b=bucket: _drop_bucket(s3, b)))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    grant = {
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
    }
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(grant))
    return bucket


def _refusal(call):
    """(code, message, HTTP status) of the ClientError ``call`` raises; success is a failure."""
    try:
        answer = call()
    except ClientError as err:
        return (
            err.response["Error"]["Code"],
            err.response["Error"].get("Message", ""),
            err.response["ResponseMetadata"]["HTTPStatusCode"],
        )
    raise AssertionError(f"ListExecutions accepted a token it never issued and answered {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListExecutions on a live export refuses a NextToken it never issued with a 400
    ValidationException naming the token's wrapping schema, while the same call without one lists.
    """
    bdx = ctx.client("bcm-data-exports")
    s3 = ctx.client("s3")
    bucket = _delivery_bucket(ctx, s3)

    name = ctx.unique_name("sim2real-bdxe-")
    arn = bdx.create_export(
        Export={
            "Name": name,
            "DataQuery": {"QueryStatement": "SELECT bill_payer_account_id FROM COST_AND_USAGE_REPORT"},
            "DestinationConfigurations": {"S3Destination": {
                "S3Bucket": bucket,
                "S3Prefix": "runs",
                "S3Region": ctx.region,
                "S3OutputConfigurations": {
                    "OutputType": "CUSTOM", "Format": "PARQUET",
                    "Compression": "PARQUET", "Overwrite": "OVERWRITE_REPORT",
                },
            }},
            "RefreshCadence": {"Frequency": "SYNCHRONOUS"},
        },
        ResourceTags=[{"Key": "sim2real", "Value": CHECK}],
    )["ExportArn"]
    ctx.on_cleanup(_swallow("ResourceNotFoundException")(lambda a=arn: _drop_export(bdx, a)))

    listed = bdx.list_executions(ExportArn=arn, MaxResults=5)
    assert isinstance(listed.get("Executions"), list), (
        f"ListExecutions without a token returned no Executions list; keys {sorted(listed)!r}"
    )

    # The service reads the decoded token's first two bytes as a signed big-endian schema number.
    schema = int.from_bytes(base64.b64decode(_FOREIGN_TOKEN)[:2], "big", signed=True)
    expected = (
        "ValidationException",
        "Pagination token exception in operation 'ListExecutions': "
        f"invalid payload wrapping schema {schema}",
        400,
    )
    got = _refusal(lambda: bdx.list_executions(ExportArn=arn, MaxResults=5, NextToken=_FOREIGN_TOKEN))
    assert got == expected, f"an unissued NextToken gave {got!r}, expected {expected!r}"

    still = bdx.get_export(ExportArn=arn)["Export"]
    assert still["Name"] == name, f"after the refusal GetExport named {still['Name']!r}, not {name!r}"
    relisted = bdx.list_executions(ExportArn=arn, MaxResults=5)
    assert isinstance(relisted.get("Executions"), list), (
        f"the tokenless call failed to list after the refusal; keys {sorted(relisted)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
