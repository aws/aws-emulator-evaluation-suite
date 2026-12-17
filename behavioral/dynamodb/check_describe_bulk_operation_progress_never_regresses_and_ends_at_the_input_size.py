"""describe-bulk-operation-progress-never-regresses-and-ends-at-the-input-size."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-bulk-operation-progress-never-regresses-and-ends-at-the-input-size"
GROUP = "bulk-operations"
SERVICES = ["dynamodb"]

_DONE = {"COMPLETED", "COMPLETED_WITH_ERRORS", "CANCELLED", "FAILED"}
_FIELDS = ("ProcessedItemCount", "ProcessedInputBytes", "TotalInputBytes")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _purge(s3, bucket: str) -> None:
    """Remove the bucket's objects and the bucket, with backoff while a report still lands."""
    for attempt in range(7):
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        try:
            s3.delete_bucket(Bucket=bucket)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NoSuchBucket":
                return
            if code != "BucketNotEmpty" or attempt == 6:
                raise
            time.sleep(min(2 ** attempt, 20))


def _gone(ddb, name: str) -> None:
    _teardown(lambda: ddb.delete_table(TableName=name), "ResourceNotFoundException")()
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150})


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


def _settle(ddb, arn: str) -> None:
    """Cancel the operation if it still runs, then wait (bounded) until it is terminal."""
    d = ddb.describe_bulk_operation(BulkOperationArn=arn)["BulkOperationDescription"]
    if d["BulkOperationStatus"] in _DONE:
        return
    _cancel(ddb, arn, _DONE, "ResourceNotFoundException")
    for _ in range(60):
        d = ddb.describe_bulk_operation(BulkOperationArn=arn)["BulkOperationDescription"]
        if d["BulkOperationStatus"] in _DONE:
            return
        time.sleep(2)
    raise AssertionError(f"the bulk operation stayed {d['BulkOperationStatus']!r} after cancel")


def _record(i: int, j: int) -> str:
    return json.dumps({"Item": {"k": {"S": f"obj{i}-row{j:02d}"}, "v": {"N": str(i * 100 + j)}}})


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """DescribeBulkOperation's progress counters never decrease between reads, TotalInputBytes
    never changes once reported, and at completion both byte counts equal the staged S3 bytes.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/BulkPutItems.Requesting.html
    """
    ddb = ctx.client("dynamodb")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-bpi-prog-")
    table = ctx.unique_name("sim2real-bpi-prog-")

    where = {}
    if ctx.region != "us-east-1":
        where["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(lambda: _purge(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket,
                          Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    per_object = {0: 12, 1: 7}
    keys = []
    for i, n in per_object.items():
        key = f"feed/chunk-{i}.json"
        s3.put_object(Bucket=bucket, Key=key,
                      Body="".join(_record(i, j) + "\n" for j in range(n)).encode())
        keys.append(key)
    # The staged size comes from S3 itself, an independent read of what the operation consumes.
    staged = sum(s3.head_object(Bucket=bucket, Key=k)["ContentLength"] for k in keys)

    ddb.create_table(TableName=table, KeySchema=[{"AttributeName": "k", "KeyType": "HASH"}],
                     AttributeDefinitions=[{"AttributeName": "k", "AttributeType": "S"}],
                     BillingMode="PAY_PER_REQUEST", Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: _gone(ddb, table))
    ddb.get_waiter("table_exists").wait(TableName=table,
                                        WaiterConfig={"Delay": 2, "MaxAttempts": 120})

    arn = ddb.start_bulk_put_items(
        ClientToken=str(uuid.uuid4()), TableName=table,
        InputS3Configuration={"S3Bucket": bucket, "S3KeyPrefix": "feed/",
                              "InputFormat": "DYNAMODB_JSON", "InputCompressionType": "NONE"},
        OutputS3Configuration={"S3Bucket": bucket, "S3KeyPrefix": "out/",
                               "OutputType": ["ERROR"]})["BulkOperationDescription"][
        "BulkOperationArn"]
    ctx.on_cleanup(lambda: _settle(ddb, arn))

    reads = []
    left = ctx.time_left()
    left = 900.0 if left is None else left
    deadline = time.monotonic() + max(60.0, left - 150.0)
    pause = 2.0
    while True:
        d = ddb.describe_bulk_operation(BulkOperationArn=arn)["BulkOperationDescription"]
        reads.append({f: d.get(f) for f in _FIELDS})
        if d["BulkOperationStatus"] in _DONE:
            final = d
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the operation is still {d['BulkOperationStatus']!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 8.0)

    for field in ("ProcessedItemCount", "ProcessedInputBytes"):
        seen = [r[field] or 0 for r in reads]
        assert seen == sorted(seen), f"{field} went backwards across reads: {seen!r}"
    totals = {r["TotalInputBytes"] for r in reads if r["TotalInputBytes"] is not None}
    assert totals == {staged}, (
        f"TotalInputBytes was reported as {sorted(totals)!r}; the staged objects hold {staged}")
    over = [r for r in reads if r["TotalInputBytes"] is not None
            and (r["ProcessedInputBytes"] or 0) > r["TotalInputBytes"]]
    assert over == [], f"reads showed more bytes processed than the input holds: {over!r}"

    end = {f: final.get(f) for f in _FIELDS}
    want = {"ProcessedItemCount": sum(per_object.values()), "ProcessedInputBytes": staged,
            "TotalInputBytes": staged}
    assert (final["BulkOperationStatus"], end) == ("COMPLETED", want), (
        f"the operation ended {final['BulkOperationStatus']!r} with {end!r}, expected {want!r}")

    count = ddb.scan(TableName=table, Select="COUNT", ConsistentRead=True)["Count"]
    assert count == sum(per_object.values()), f"the table holds {count} items after the load"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
