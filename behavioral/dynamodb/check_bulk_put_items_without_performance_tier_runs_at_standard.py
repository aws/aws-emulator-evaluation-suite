"""bulk-put-items-without-performance-tier-runs-at-standard."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bulk-put-items-without-performance-tier-runs-at-standard"
GROUP = "bulk-put-items"
SERVICES = ["dynamodb"]

_TERMINAL_STATES = {"COMPLETED", "COMPLETED_WITH_ERRORS", "CANCELLED", "FAILED"}
_ROWS = [{"Item": {"pk": {"S": f"row-{n}"}, "qty": {"N": str(n * 3)}}} for n in range(1, 4)]


def _quiet_if_gone(action, *absent: str):
    """Teardown that runs ``action``; it raises unless the error is one of the ``absent`` codes."""

    def teardown() -> None:
        try:
            action()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent:
                raise

    return teardown


def _clear_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        objs = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if objs:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": objs, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _retire_table(ddb, table: str) -> None:
    ddb.delete_table(TableName=table)
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})


def _terminal(ctx, ddb, arn: str) -> dict:
    """Describe the bulk operation until its status is terminal, bounded by the check's budget."""
    stop = time.monotonic() + max(30.0, (ctx.time_left() or 600.0) - 60.0)
    while True:
        got = ddb.describe_bulk_operation(BulkOperationArn=arn)["BulkOperationDescription"]
        if got["BulkOperationStatus"] in _TERMINAL_STATES:
            return got
        if time.monotonic() > stop:
            raise AssertionError(f"bulk operation is still {got['BulkOperationStatus']!r}")
        time.sleep(2)


def _wind_down(ctx, ddb, arn: str) -> None:
    """Cleanup: a run still in progress is cancelled, then awaited to its terminal status."""
    now = ddb.describe_bulk_operation(BulkOperationArn=arn)["BulkOperationDescription"]
    if now["BulkOperationStatus"] == "IN_PROGRESS":
        ddb.cancel_bulk_operation(BulkOperationArn=arn)
    _terminal(ctx, ddb, arn)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """A bulk put started with no PerformanceTier runs at STANDARD: the start answer and a later
    describe both report it, and every staged item is then readable from the table.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_StartBulkPutItems.html
    """
    ddb = ctx.client("dynamodb")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-bpstd-").lower()[:63]
    table = ctx.unique_name("sim2real-bpstd-")
    marker = [{"Key": "sim2real", "Value": CHECK}]

    placement = {}
    # CreateBucket in us-east-1 takes no LocationConstraint; every other Region needs one.
    if ctx.region != "us-east-1":
        placement["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **placement)
    ctx.on_cleanup(_quiet_if_gone(lambda: _clear_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": marker})

    ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST", Tags=marker,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
    )
    ctx.on_cleanup(_quiet_if_gone(lambda: _retire_table(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    s3.put_object(Bucket=bucket, Key="stage/rows.json",
                  Body="".join(json.dumps(r) + "\n" for r in _ROWS).encode())

    begun = ddb.start_bulk_put_items(
        TableName=table,
        InputS3Configuration={"S3Bucket": bucket, "S3KeyPrefix": "stage/",
                              "InputFormat": "DYNAMODB_JSON"},
        OutputS3Configuration={"S3Bucket": bucket, "S3KeyPrefix": "results",
                               "OutputType": ["ERROR"]},
    )["BulkOperationDescription"]
    arn = begun["BulkOperationArn"]
    ctx.on_cleanup(_quiet_if_gone(lambda a=arn: _wind_down(ctx, ddb, a),
                                  "ResourceNotFoundException"))
    assert begun.get("PerformanceTier") == "STANDARD", (
        f"StartBulkPutItems with no tier answered PerformanceTier {begun.get('PerformanceTier')!r}"
    )

    final = _terminal(ctx, ddb, arn)
    assert final.get("PerformanceTier") == "STANDARD", (
        f"DescribeBulkOperation reports PerformanceTier {final.get('PerformanceTier')!r}, "
        f"expected the STANDARD default"
    )
    result = (final["BulkOperationStatus"], final.get("FailedItemCount"),
              final.get("ProcessedItemCount"))
    assert result == ("COMPLETED", 0, len(_ROWS)), (
        f"(status, FailedItemCount, ProcessedItemCount) was {result!r}, "
        f"expected ('COMPLETED', 0, {len(_ROWS)})"
    )

    for row in _ROWS:
        key = {"pk": row["Item"]["pk"]}
        item = ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item")
        assert item == row["Item"], f"item {key!r} reads {item!r} after the run"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
