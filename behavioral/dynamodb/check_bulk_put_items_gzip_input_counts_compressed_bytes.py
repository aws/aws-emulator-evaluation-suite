"""bulk-put-items-gzip-input-counts-compressed-bytes."""
from __future__ import annotations

import gzip
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bulk-put-items-gzip-input-counts-compressed-bytes"
GROUP = "bulk-operations"
SERVICES = ["dynamodb"]

_RUN_WAIT_S = 600.0
_FINAL = ("COMPLETED", "COMPLETED_WITH_ERRORS", "CANCELLED", "FAILED")
_SOURCE_KEY = "packed/rows.json.gz"
_ROWS = 40


def _within(ctx, cap_s: float) -> float:
    """Seconds a wait may take: ``cap_s``, cut to the runner's remaining time less a margin."""
    left = ctx.time_left()
    return cap_s if left is None else max(10.0, min(cap_s, left - 15.0))


def _empty_and_drop(s3, bucket: str) -> None:
    """Remove every object in ``bucket``, then the bucket; a vanished bucket is already gone."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _drop_table(ddb, table: str) -> None:
    try:
        ddb.delete_table(TableName=table)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 120}
    )


def _cancel(ddb, arn: str, final, *gone: str) -> None:
    """Cancel the operation; a ValidationException passes only once the run shows a final status."""
    try:
        ddb.cancel_bulk_operation(BulkOperationArn=arn)
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code in gone:
            return
        if code != "ValidationException":
            raise
        desc = ddb.describe_bulk_operation(BulkOperationArn=arn)["BulkOperationDescription"]
        if desc["BulkOperationStatus"] not in final:
            raise


def _stop(ddb, arn: str, budget_s: float = 120.0) -> None:
    """Cancel the operation unless it already ended, and wait for its final status."""
    deadline = time.monotonic() + budget_s
    desc = ddb.describe_bulk_operation(BulkOperationArn=arn)["BulkOperationDescription"]
    if desc["BulkOperationStatus"] not in _FINAL:
        _cancel(ddb, arn, _FINAL)
    while True:
        desc = ddb.describe_bulk_operation(BulkOperationArn=arn)["BulkOperationDescription"]
        if desc["BulkOperationStatus"] in _FINAL:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"bulk operation still {desc['BulkOperationStatus']!r} in cleanup")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A GZIP-compressed bulk input is decompressed and every record written, and the byte progress
    counts the stored compressed object: whenever TotalInputBytes is reported it is that size.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/BulkPutItems.Requesting.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/BulkPutItems.Format.html
    """
    ddb = ctx.client("dynamodb")
    s3 = ctx.client("s3")
    table = ctx.unique_name("sim2real-bpgz-")
    bucket = ctx.unique_name("sim2real-bpgz-")

    # S3 refuses a LocationConstraint naming us-east-1, its default Region.
    placement = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=bucket, **placement)
    ctx.on_cleanup(lambda: _empty_and_drop(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_table(ddb, table))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    rows = {
        f"row-{i:03d}": {"pk": {"S": f"row-{i:03d}"}, "filler": {"S": "abcdefgh" * 16}}
        for i in range(_ROWS)
    }
    plain = "".join(json.dumps({"Item": item}) + "\n" for item in rows.values()).encode()
    packed = gzip.compress(plain, mtime=0)
    assert len(packed) < len(plain) // 4, (
        f"the staged input compressed to {len(packed)} of {len(plain)} bytes; it must shrink"
    )
    s3.put_object(Bucket=bucket, Key=_SOURCE_KEY, Body=packed)
    stored = s3.head_object(Bucket=bucket, Key=_SOURCE_KEY)["ContentLength"]
    assert stored == len(packed), f"the stored object is {stored} bytes, wrote {len(packed)}"

    started = ddb.start_bulk_put_items(
        TableName=table,
        InputS3Configuration={
            "S3Bucket": bucket, "S3KeyPrefix": _SOURCE_KEY,
            "InputFormat": "DYNAMODB_JSON", "InputCompressionType": "GZIP",
        },
        OutputS3Configuration={"S3Bucket": bucket, "S3KeyPrefix": "gz-out", "OutputType": ["ERROR"]},
    )
    arn = started["BulkOperationDescription"]["BulkOperationArn"]
    ctx.on_cleanup(lambda op=arn: _stop(ddb, op))

    # Every read on the way to the final status must agree with the stored size once it reports one.
    budget_s = _within(ctx, _RUN_WAIT_S)
    deadline = time.monotonic() + budget_s
    while True:
        desc = ddb.describe_bulk_operation(BulkOperationArn=arn)["BulkOperationDescription"]
        total = desc.get("TotalInputBytes")
        progress = desc.get("ProcessedInputBytes", 0)
        assert total in (None, stored), (
            f"TotalInputBytes read {total!r} while {desc['BulkOperationStatus']!r}; "
            f"the stored compressed input is {stored} bytes"
        )
        assert progress <= stored, (
            f"ProcessedInputBytes read {progress!r}, beyond the {stored} stored input bytes"
        )
        if desc["BulkOperationStatus"] in _FINAL:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"bulk operation still {desc['BulkOperationStatus']!r} after {budget_s:.0f}s")
        time.sleep(2)

    summary = (desc["BulkOperationStatus"], desc.get("ProcessedItemCount"), desc.get("FailedItemCount"))
    assert summary == ("COMPLETED", _ROWS, 0), (
        f"status, processed and failed counts were {summary!r}, expected ('COMPLETED', {_ROWS}, 0); "
        f"failure code {desc.get('FailureCode')!r}"
    )
    byte_counts = (desc.get("TotalInputBytes"), desc.get("ProcessedInputBytes"))
    assert byte_counts == (stored, stored), (
        f"the finished run reports total and processed bytes {byte_counts!r}; the compressed object "
        f"is {stored} bytes and its decompressed records {len(plain)}"
    )
    assert desc["InputS3Configuration"].get("InputCompressionType") == "GZIP", (
        f"the operation reports compression {desc['InputS3Configuration'].get('InputCompressionType')!r}"
    )

    landed = {
        item["pk"]["S"]: item
        for page in ddb.get_paginator("scan").paginate(TableName=table, ConsistentRead=True)
        for item in page["Items"]
    }
    assert landed == rows, (
        f"the table holds {len(landed)} items; missing {sorted(set(rows) - set(landed))[:5]!r}, "
        f"unexpected {sorted(set(landed) - set(rows))[:5]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
