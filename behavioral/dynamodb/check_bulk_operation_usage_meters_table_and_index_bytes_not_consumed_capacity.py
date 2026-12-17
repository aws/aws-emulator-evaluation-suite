"""bulk-operation-usage-meters-table-and-index-bytes-not-consumed-capacity."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bulk-operation-usage-meters-table-and-index-bytes-not-consumed-capacity"
GROUP = "bulk-put-items"
SERVICES = ["dynamodb"]

_INDEX = "by-colour"
_SOURCE = "feed/"
_RESULTS = "outcome/"
# Two rows carry the index key and two do not, so the index receives fewer writes than the table.
_ROWS = [
    {"pk": {"S": "tile-1"}, "colour": {"S": "teal"}, "note": {"S": "x" * 600}},
    {"pk": {"S": "tile-2"}, "colour": {"S": "amber"}, "note": {"S": "y" * 600}},
    {"pk": {"S": "tile-3"}, "note": {"S": "z" * 600}},
    {"pk": {"S": "tile-4"}, "note": {"S": "w" * 600}},
]
_FINAL = {"COMPLETED", "COMPLETED_WITH_ERRORS", "CANCELLED", "FAILED"}


def _budget(ctx, cap_s: float) -> float:
    """``cap_s``, or less when the check's own budget is nearly spent."""
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(15.0, min(cap_s, left - 20.0))


def _clear_bucket(s3, bucket: str) -> None:
    """Delete each object the run wrote into ``bucket`` and then ``bucket``."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _remove_table(ddb, table: str) -> None:
    """Delete ``table``, waiting out a bulk run that still holds it, then wait for it to vanish."""
    pause = 1.0
    for attempt in range(8):
        try:
            ddb.delete_table(TableName=table)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ResourceInUseException" or attempt == 7:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 16.0)
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 120}
    )


def _finish(ddb, arn: str) -> None:
    """Cancel an unfinished run and wait until it reports a final status."""
    state = ddb.describe_bulk_operation(BulkOperationArn=arn)[
        "BulkOperationDescription"]["BulkOperationStatus"]
    if state not in _FINAL and state != "CANCELLING":
        ddb.cancel_bulk_operation(BulkOperationArn=arn)
    deadline = time.monotonic() + 90.0
    while state not in _FINAL:
        if time.monotonic() > deadline:
            raise AssertionError(f"bulk run left {state!r} at the end of cleanup")
        time.sleep(2)
        state = ddb.describe_bulk_operation(BulkOperationArn=arn)[
            "BulkOperationDescription"]["BulkOperationStatus"]


def _await_final(ddb, arn: str, budget_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        desc = ddb.describe_bulk_operation(BulkOperationArn=arn)["BulkOperationDescription"]
        if desc["BulkOperationStatus"] in _FINAL:
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(
                f"bulk run was {desc['BulkOperationStatus']!r} when {budget_s:.0f}s ran out"
            )
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """A finished bulk put reports its writes as BulkOperationUsage bytes per table and index,
    with no ConsumedCapacity, while a PutItem on the same table still reports ConsumedCapacity.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/BulkPutItems.Output.html
    """
    ddb = ctx.client("dynamodb")
    s3 = ctx.client("s3")
    table = ctx.unique_name("sim2real-bpu-")
    bucket = ctx.unique_name("sim2real-bpu-").lower()

    where = {}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        where["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(lambda: _clear_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    lines = "".join(json.dumps({"Item": row}) + "\n" for row in _ROWS)
    s3.put_object(Bucket=bucket, Key=f"{_SOURCE}tiles.json", Body=lines.encode())

    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[
            {"AttributeName": "pk", "AttributeType": "S"},
            {"AttributeName": "colour", "AttributeType": "S"},
        ],
        GlobalSecondaryIndexes=[{
            "IndexName": _INDEX,
            "KeySchema": [{"AttributeName": "colour", "KeyType": "HASH"}],
            "Projection": {"ProjectionType": "KEYS_ONLY"},
        }],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _remove_table(ddb, table))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )

    arn = ddb.start_bulk_put_items(
        TableName=table,
        InputS3Configuration={"S3Bucket": bucket, "S3KeyPrefix": _SOURCE,
                              "InputFormat": "DYNAMODB_JSON"},
        OutputS3Configuration={"S3Bucket": bucket, "S3KeyPrefix": _RESULTS,
                               "OutputType": ["ERROR"]},
    )["BulkOperationDescription"]["BulkOperationArn"]
    ctx.on_cleanup(lambda op=arn: _finish(ddb, op))

    done = _await_final(ddb, arn, _budget(ctx, 600.0))
    assert done["BulkOperationStatus"] == "COMPLETED", (
        f"the run ended {done['BulkOperationStatus']!r}, failure {done.get('FailureCode')!r}"
    )
    assert "ConsumedCapacity" not in done, (
        f"DescribeBulkOperation carried ConsumedCapacity {done['ConsumedCapacity']!r}"
    )
    usage = done.get("BulkOperationUsage")
    assert isinstance(usage, list) and len(usage) == 1, (
        f"BulkOperationUsage was {usage!r}, expected one entry for the one target table"
    )
    entry = usage[0]
    assert entry.get("TableName") == table, (
        f"the usage entry names table {entry.get('TableName')!r}"
    )
    table_bytes = entry["Table"]["BulkPutBytes"]
    index_bytes = entry.get("GlobalSecondaryIndexes", {})
    assert set(index_bytes) == {_INDEX}, (
        f"usage lists global secondary indexes {sorted(index_bytes)!r}, expected only {_INDEX!r}"
    )
    gsi_bytes = index_bytes[_INDEX]["BulkPutBytes"]
    assert 0 < gsi_bytes < table_bytes, (
        f"index bytes {gsi_bytes!r} against table bytes {table_bytes!r}: two of four rows "
        "carry the index key, so the index must be metered above zero and below the table"
    )
    # Each row here is under 1 KB, and each write to the table or the index meters one 1 KB unit.
    assert (table_bytes, gsi_bytes) == (1024 * len(_ROWS), 1024 * 2), (
        f"table/index bytes were {(table_bytes, gsi_bytes)!r} for four sub-1 KB rows, two indexed"
    )
    assert entry["BulkPutBytes"] == table_bytes + gsi_bytes, (
        f"the total {entry['BulkPutBytes']!r} is not table {table_bytes!r} plus index {gsi_bytes!r}"
    )

    stored = set()
    for page in ddb.get_paginator("scan").paginate(TableName=table, ConsistentRead=True):
        stored |= {row["pk"]["S"] for row in page["Items"]}
    assert stored == {row["pk"]["S"] for row in _ROWS}, f"the table holds {sorted(stored)!r}"

    put = ddb.put_item(
        TableName=table,
        Item={"pk": {"S": "tile-5"}, "colour": {"S": "teal"}},
        ReturnConsumedCapacity="INDEXES",
    )
    consumed = put.get("ConsumedCapacity", {})
    assert consumed.get("TableName") == table and _INDEX in consumed.get(
        "GlobalSecondaryIndexes", {}), (
        f"PutItem with ReturnConsumedCapacity=INDEXES answered ConsumedCapacity {consumed!r}"
    )

    again = ddb.describe_bulk_operation(BulkOperationArn=arn)["BulkOperationDescription"]
    assert again.get("BulkOperationUsage") == usage, (
        f"a later item write changed the finished run's usage to {again.get('BulkOperationUsage')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
