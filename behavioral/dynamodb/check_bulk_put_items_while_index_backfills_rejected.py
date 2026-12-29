"""bulk-put-items-while-index-backfills-rejected."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bulk-put-items-while-index-backfills-rejected"
GROUP = "bulk-operations"
SERVICES = ["dynamodb"]

_INDEX_BUDGET_S = 1200.0
_LOAD_BUDGET_S = 600.0
_SRC = "rows/"
_REPORT = "report/"
_INDEX = "by-shelf"
_ENDED = {"COMPLETED", "COMPLETED_WITH_ERRORS", "CANCELLED", "FAILED"}
_ROWS = [
    {"pk": {"S": "crate-a"}, "shelf": {"S": "north"}, "qty": {"N": "4"}},
    {"pk": {"S": "crate-b"}, "shelf": {"S": "north"}, "qty": {"N": "9"}},
]


def _deadline(ctx, budget_s: float) -> float:
    left = ctx.time_left()
    span = budget_s if left is None else max(10.0, min(budget_s, left - 90.0))
    return time.monotonic() + span


def _empty_bucket(s3, bucket: str) -> None:
    """Remove every object and then ``bucket``; a report written late is retried with backoff."""
    for attempt in range(6):
        try:
            for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
                for obj in page.get("Contents", []):
                    s3.delete_object(Bucket=bucket, Key=obj["Key"])
            s3.delete_bucket(Bucket=bucket)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NoSuchBucket":
                return
            if code != "BucketNotEmpty" or attempt == 5:
                raise
            time.sleep(2 ** attempt)


def _drop_table(ddb, table: str) -> None:
    """Delete ``table`` once no index build holds it; a bulk run still ending may hold it too."""
    limit = time.monotonic() + 240
    while True:
        try:
            desc = ddb.describe_table(TableName=table)["Table"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        busy = [g["IndexName"] for g in desc.get("GlobalSecondaryIndexes", [])
                if g["IndexStatus"] != "ACTIVE"]
        if not busy or time.monotonic() > limit:
            break
        time.sleep(2)
    for attempt in range(7):
        try:
            ddb.delete_table(TableName=table)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ResourceInUseException" or attempt == 6:
                raise
            time.sleep(min(2 ** (attempt + 1), 16))
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


def _describe_op(ddb, arn: str) -> dict:
    return ddb.describe_bulk_operation(BulkOperationArn=arn)["BulkOperationDescription"]


def _stop_op(ddb, arn: str) -> None:
    """Cancel the bulk operation unless it already ended, then wait until it has."""
    state = _describe_op(ddb, arn)["BulkOperationStatus"]
    if state in _ENDED:
        return
    if state != "CANCELLING":
        ddb.cancel_bulk_operation(BulkOperationArn=arn)
    limit = time.monotonic() + 120
    while _describe_op(ddb, arn)["BulkOperationStatus"] not in _ENDED:
        if time.monotonic() > limit:
            raise AssertionError("the bulk operation had not ended 120 s after its cancel")
        time.sleep(2)


def _index_active(ddb, table: str, until: float) -> dict:
    """Poll DescribeTable until the table and the new index both read ACTIVE."""
    while True:
        desc = ddb.describe_table(TableName=table)["Table"]
        states = {g["IndexName"]: g["IndexStatus"] for g in desc.get("GlobalSecondaryIndexes", [])}
        if desc["TableStatus"] == "ACTIVE" and states.get(_INDEX) == "ACTIVE":
            return desc
        if time.monotonic() > until:
            raise AssertionError(f"table {desc['TableStatus']!r}, indexes {states!r} at the deadline")
        time.sleep(2)


def _ops_on(ddb, table: str, since, ctx) -> set:
    """ARNs of the bulk operations started at or after ``since`` whose description names ``table``."""
    found, token = set(), None
    until = _deadline(ctx, 120.0)
    while True:
        page = ddb.list_bulk_operations(**({"NextToken": token} if token else {}))
        for summary in page.get("BulkOperationsSummaryList", []):
            if summary["StartTime"] < since:
                continue
            desc = _describe_op(ddb, summary["BulkOperationArn"])
            if table in [t.get("TableName") for t in desc.get("TableDetails", [])]:
                found.add(summary["BulkOperationArn"])
        token = page.get("NextToken")
        if not token:
            return found
        if time.monotonic() > until:
            raise AssertionError("ListBulkOperations was still paging at its deadline")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """StartBulkPutItems on a table whose new global secondary index is still being built is
    refused with ResourceInUseException and starts no operation; once the index is ACTIVE the same
    request loads every record, and the loaded items are served through that index.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/BulkPutItems.Requesting.html
    """
    ddb = ctx.client("dynamodb")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-bpidx-").lower()
    table = ctx.unique_name("sim2real-bpidx-")

    where = {}
    # Outside us-east-1 the bucket's Region is passed as its LocationConstraint.
    if ctx.region != "us-east-1":
        where["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(lambda: _empty_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    lines = "".join(json.dumps({"Item": row}, sort_keys=True) + "\n" for row in _ROWS)
    s3.put_object(Bucket=bucket, Key=f"{_SRC}batch.json", Body=lines.encode())

    created = ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TableDescription"]
    ctx.on_cleanup(lambda: _drop_table(ddb, table))
    # Operations are listed account-wide; only those started from here on are read.
    since = created["CreationDateTime"] - datetime.timedelta(minutes=5)
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )
    seed = {"pk": {"S": "crate-z"}, "shelf": {"S": "south"}, "qty": {"N": "1"}}
    ddb.put_item(TableName=table, Item=seed)
    got = ddb.get_item(TableName=table, Key={"pk": seed["pk"]}, ConsistentRead=True).get("Item")
    assert got == seed, f"the table did not serve its seed item before the index: {got!r}"

    ddb.update_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "shelf", "AttributeType": "S"}],
        GlobalSecondaryIndexUpdates=[{"Create": {
            "IndexName": _INDEX,
            "KeySchema": [{"AttributeName": "shelf", "KeyType": "HASH"}],
            "Projection": {"ProjectionType": "ALL"},
        }}],
    )

    request = {
        "TableName": table,
        "InputS3Configuration": {"S3Bucket": bucket, "S3KeyPrefix": _SRC,
                                 "InputFormat": "DYNAMODB_JSON"},
        "OutputS3Configuration": {"S3Bucket": bucket, "S3KeyPrefix": _REPORT,
                                  "OutputType": ["ERROR"]},
    }
    accepted, refusal = None, None
    try:
        accepted = ddb.start_bulk_put_items(**request)["BulkOperationDescription"]
    except ClientError as exc:
        refusal = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        ctx.on_cleanup(lambda a=accepted["BulkOperationArn"]: _stop_op(ddb, a))
    listed = _ops_on(ddb, table, since, ctx)
    # Wait out the build before judging, so a failed assertion leaves no index holding the table.
    _index_active(ddb, table, _deadline(ctx, _INDEX_BUDGET_S))
    assert accepted is None, f"a bulk put during the index build was accepted: {accepted!r}"
    assert refusal == ("ResourceInUseException",
                       "Table has ongoing index operations, please wait and try again"), (
        f"the bulk put during the index build drew {refusal!r}"
    )
    assert listed == set(), "the refused request left a bulk operation listed for the table"

    started = ddb.start_bulk_put_items(**request)["BulkOperationDescription"]
    arn = started["BulkOperationArn"]
    ctx.on_cleanup(lambda a=arn: _stop_op(ddb, a))
    until = _deadline(ctx, _LOAD_BUDGET_S)
    while True:
        final = _describe_op(ddb, arn)
        if final["BulkOperationStatus"] in _ENDED:
            break
        if time.monotonic() > until:
            raise AssertionError(f"the bulk put is {final['BulkOperationStatus']!r} at the deadline")
        time.sleep(2)
    summary = (final["BulkOperationStatus"], final.get("ProcessedItemCount"),
               final.get("FailedItemCount"))
    assert summary == ("COMPLETED", len(_ROWS), 0), (
        f"(status, processed, failed) after the index went ACTIVE was {summary!r}"
    )
    assert _ops_on(ddb, table, since, ctx) == {arn}, (
        "the table lists bulk operations other than the one accepted once the index was ACTIVE"
    )

    for row in _ROWS:
        item = ddb.get_item(TableName=table, Key={"pk": row["pk"]}, ConsistentRead=True).get("Item")
        assert item == row, f"record {row['pk']!r} reads back as {item!r}"
    want = {r["pk"]["S"] for r in _ROWS}
    until = _deadline(ctx, 120.0)
    while True:
        page = ddb.query(TableName=table, IndexName=_INDEX,
                         KeyConditionExpression="shelf = :s",
                         ExpressionAttributeValues={":s": {"S": "north"}})
        served = {i["pk"]["S"] for i in page["Items"]}
        if served == want:
            break
        if time.monotonic() > until:
            raise AssertionError(f"the index serves {sorted(served)!r} for shelf north, "
                                 f"expected {sorted(want)!r}")
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
