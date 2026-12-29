"""list-tables-rejects-next-token-issued-by-list-exports."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-tables-rejects-next-token-issued-by-list-exports"
GROUP = "pagination"
SERVICES = ["bcm-data-exports"]


def _teardown(undo, *not_found):
    """A cleanup running ``undo()`` that raises unless the failure is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _purge(s3, bucket):
    """Delete every object, then the bucket."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _end_export(bdx, arn):
    """Delete the export and poll GetExport until it answers not found."""
    bdx.delete_export(ExportArn=arn)
    for _ in range(15):
        try:
            bdx.get_export(ExportArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("the export still read back 30 s after DeleteExport")


def _refused(call):
    """(code, message, HTTP status) of the ClientError ``call`` raises; a success raises."""
    try:
        answer = call()
    except ClientError as exc:
        return (
            exc.response["Error"]["Code"],
            exc.response["Error"].get("Message", ""),
            exc.response["ResponseMetadata"]["HTTPStatusCode"],
        )
    raise AssertionError(f"ListTables took a ListExports token and answered {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListTables refuses a NextToken that ListExports issued with a 400 ValidationException,
    while that token still pages ListExports to another export and ListTables pages its own.
    """
    bdx = ctx.client("bcm-data-exports")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-bdxtx-").lower()
    placement = {}
    if ctx.region != "us-east-1":
        placement["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **placement)
    ctx.on_cleanup(_teardown(lambda b=bucket: _purge(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "bcm-data-exports.amazonaws.com"},
        "Action": "s3:PutObject",
        "Resource": f"arn:aws:s3:::{bucket}/*",
        "Condition": {
            # Export ARNs name us-east-1 whichever Region holds the bucket.
            "ArnLike": {"aws:SourceArn": f"arn:aws:bcm-data-exports:us-east-1:{ctx.account}:export/*"},
            "StringEquals": {"aws:SourceAccount": ctx.account},
        },
    }]}))

    # Two exports of the check's own guarantee a one-item ListExports page has a successor.
    for part in ("p", "q"):
        arn = bdx.create_export(
            Export={
                "Name": ctx.unique_name(f"sim2real-bdxtx-{part}-"),
                "DataQuery": {"QueryStatement": "SELECT product_region_code FROM COST_AND_USAGE_REPORT"},
                "DestinationConfigurations": {"S3Destination": {
                    "S3Bucket": bucket, "S3Prefix": f"part-{part}", "S3Region": ctx.region,
                    "S3OutputConfigurations": {
                        "OutputType": "CUSTOM", "Format": "PARQUET",
                        "Compression": "PARQUET", "Overwrite": "OVERWRITE_REPORT",
                    },
                }},
                "RefreshCadence": {"Frequency": "SYNCHRONOUS"},
            },
            ResourceTags=[{"Key": "sim2real", "Value": CHECK}],
        )["ExportArn"]
        ctx.on_cleanup(_teardown(lambda a=arn: _end_export(bdx, a), "ResourceNotFoundException"))

    deadline = time.monotonic() + 60
    while True:
        head = bdx.list_exports(MaxResults=1)
        token = head.get("NextToken")
        if token is not None:
            assert isinstance(token, str) and 0 < len(token) <= 8192, (
                f"a one-item ListExports page carried NextToken {type(token).__name__} of "
                f"{len(token) if isinstance(token, str) else 0} chars, not a string of 1 to 8192"
            )
            break
        if time.monotonic() > deadline:
            raise AssertionError("a one-item ListExports page never carried a NextToken")
        time.sleep(2)

    got = _refused(lambda: bdx.list_tables(MaxResults=1, NextToken=token))
    expected = ("ValidationException", "", 400)
    assert got == expected, f"a ListExports token sent to ListTables gave {got!r}, expected {expected!r}"

    # ListTables honours a token of its own: it pages on to a table the first page did not hold.
    plain = bdx.list_tables(MaxResults=1)
    first = [t["TableName"] for t in plain["Tables"]]
    own = plain.get("NextToken")
    assert len(first) == 1 and isinstance(own, str) and own, (
        f"ListTables without a token gave {len(first)} table(s) and NextToken {type(own).__name__}"
    )
    onward = [t["TableName"] for t in bdx.list_tables(MaxResults=1, NextToken=own)["Tables"]]
    assert len(onward) == 1 and onward != first, (
        f"ListTables paged its own token to {onward!r} after the first page {first!r}"
    )

    time.sleep(0.6)  # fixed-wait: rate limit, ListExports allows two requests a second
    follow = bdx.list_exports(MaxResults=1, NextToken=token)
    lead = [e["ExportArn"] for e in head["Exports"]]
    paged = [e["ExportArn"] for e in follow["Exports"]]
    assert len(lead) == 1 and len(paged) == 1 and paged != lead, (
        f"after the refusal the ListExports token paged to {len(paged)} export(s) after a first page "
        f"of {len(lead)}, {'the same' if paged == lead else 'a different'} export"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
