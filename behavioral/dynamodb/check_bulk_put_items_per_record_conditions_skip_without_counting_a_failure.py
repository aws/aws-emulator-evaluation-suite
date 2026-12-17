"""bulk-put-items-per-record-conditions-skip-without-counting-a-failure."""
from __future__ import annotations

import gzip
import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bulk-put-items-per-record-conditions-skip-without-counting-a-failure"
GROUP = "bulk-put-items"
SERVICES = ["dynamodb"]

_DONE = frozenset({"COMPLETED", "COMPLETED_WITH_ERRORS", "CANCELLED", "FAILED"})


def _swallow(undo, *gone: str):
    """A teardown running ``undo()`` that tolerates only the codes in ``gone``."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return go


def _wait_s(ctx, cap_s: float) -> float:
    """A wait bound of at most ``cap_s`` inside what the runner still allows."""
    left = ctx.time_left()
    return cap_s if left is None else max(10.0, min(cap_s, left - 60.0))


def _remove_bucket(s3, bucket: str) -> None:
    """Empty ``bucket`` and delete it; a report object landing late is swept on a later pass."""
    for attempt in range(6):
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
            if code != "BucketNotEmpty" or attempt == 5:
                raise
        time.sleep(2 ** attempt)


def _remove_table(ddb, table: str) -> None:
    _swallow(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException")()
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 150})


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


def _finish(ddb, arn: str) -> None:
    """Cancel the operation if it is still running and wait for a terminal status."""
    desc = ddb.describe_bulk_operation(BulkOperationArn=arn)["BulkOperationDescription"]
    if desc["BulkOperationStatus"] in _DONE:
        return
    _cancel(ddb, arn, _DONE, "ResourceNotFoundException")
    deadline = time.monotonic() + 240
    while desc["BulkOperationStatus"] not in _DONE:
        if time.monotonic() > deadline:
            raise AssertionError(f"bulk operation still {desc['BulkOperationStatus']!r}")
        time.sleep(2)
        desc = ddb.describe_bulk_operation(BulkOperationArn=arn)["BulkOperationDescription"]


def _record(key: str, n: int, condition: dict | None = None) -> str:
    rec = {"Item": {"pk": {"S": key}, "n": {"N": str(n)}}}
    rec.update(condition or {})
    return json.dumps(rec, separators=(",", ":"))


def _jsonl_gz(s3, bucket: str, keys: list) -> list:
    return [json.loads(line) for k in keys for line in gzip.decompress(
        s3.get_object(Bucket=bucket, Key=k)["Body"].read()).decode().splitlines() if line]


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """A bulk put honours each record's own condition: a failed insert-only guard skips its item,
    leaves the stored item as it was, is reported with both images and is not counted as failed.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/BulkPutItems.Format.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/BulkPutItems.Output.html
    """
    ddb = ctx.client("dynamodb")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-ddb-bpcond-")
    table = ctx.unique_name("sim2real-ddb-bpcond-t-")

    where = {}
    # CreateBucket takes a LocationConstraint everywhere but us-east-1.
    if ctx.region != "us-east-1":
        where["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(lambda: _remove_bucket(s3, bucket))

    ddb.create_table(TableName=table, BillingMode="PAY_PER_REQUEST",
                     KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
                     AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
                     Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: _remove_table(ddb, table))
    ddb.get_waiter("table_exists").wait(TableName=table,
                                        WaiterConfig={"Delay": 2, "MaxAttempts": 150})

    # Two items exist before the bulk put: one an insert-only record must not touch, one a
    # version guard allows to be replaced.
    for key in ("held", "aged"):
        ddb.put_item(TableName=table, Item={"pk": {"S": key}, "n": {"N": "1"}})

    insert_only = {"ConditionExpression": "attribute_not_exists(pk)"}
    newer = {"ConditionExpression": "#n < :next", "ExpressionAttributeNames": {"#n": "n"},
             "ExpressionAttributeValues": {":next": {"N": "4"}}}
    lines = [
        _record("fresh", 2, insert_only),
        _record("held", 9, insert_only),
        _record("aged", 4, newer),
        _record("plain", 6),
    ]
    source = "in/part-0.json"
    s3.put_object(Bucket=bucket, Key=source, Body=("\n".join(lines) + "\n").encode())

    desc = ddb.start_bulk_put_items(
        ClientToken=str(uuid.uuid4()),
        TableName=table,
        InputS3Configuration={"S3Bucket": bucket, "S3KeyPrefix": "in/",
                              "InputFormat": "DYNAMODB_JSON"},
        OutputS3Configuration={"S3Bucket": bucket, "S3KeyPrefix": "out",
                               "OutputType": ["ERROR", "CONDITION_CHECK_FAILURE"]},
    )["BulkOperationDescription"]
    arn = desc["BulkOperationArn"]
    ctx.on_cleanup(lambda: _finish(ddb, arn))
    minted = re.fullmatch(
        rf"arn:aws[a-z-]*:dynamodb:{re.escape(ctx.region)}:{ctx.account}"
        r":bulk-operation/(?P<op>[0-9]{14}-[0-9a-f]{8})", arn)
    assert minted is not None, (
        f"BulkOperationArn {arn.replace(ctx.account, '<account>')!r} is not "
        "arn:<partition>:dynamodb:<region>:<account>:bulk-operation/<14 digits>-<8 hex>"
    )

    deadline = time.monotonic() + _wait_s(ctx, 1500.0)
    while True:
        desc = ddb.describe_bulk_operation(BulkOperationArn=arn)["BulkOperationDescription"]
        if desc["BulkOperationStatus"] in _DONE:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"bulk operation still {desc['BulkOperationStatus']!r}")
        time.sleep(2)

    summary = (desc["BulkOperationStatus"], desc.get("FailedItemCount"),
               desc.get("ProcessedItemCount"))
    assert summary == ("COMPLETED", 0, len(lines)), (
        f"(status, failed, processed) was {summary!r}, failure {desc.get('FailureCode')!r}; "
        f"expected ('COMPLETED', 0, {len(lines)}): a skipped record is processed, not failed"
    )

    stored = {i["pk"]["S"]: i["n"]["N"]
              for i in ddb.scan(TableName=table, ConsistentRead=True)["Items"]}
    assert stored == {"fresh": "2", "held": "1", "aged": "4", "plain": "6"}, (
        f"table after the bulk put holds {stored!r}; the guarded 'held' item must stay at 1"
    )

    root = f"out/AWSDynamoDB/BulkOperation/{ctx.account}:{minted['op']}"
    keys = [o["Key"] for page in s3.get_paginator("list_objects_v2").paginate(
        Bucket=bucket, Prefix=root) for o in page.get("Contents", [])]
    errors = [k for k in keys if "/output/errors/" in k]
    skipped = [k for k in keys if "/output/condition-check-failures/" in k]
    assert errors == [], f"a run with no invalid record wrote error reports {errors!r}"
    rows = _jsonl_gz(s3, bucket, skipped)
    got = [(r.get("itemLocation"), r.get("oldImage"), r.get("newImage")) for r in rows]
    assert got == [(
        {"inputSourceArn": f"arn:aws:s3:::{bucket}/{source}", "itemIndex": 1},
        {"Item": {"pk": {"S": "held"}, "n": {"N": "1"}}},
        {"Item": {"pk": {"S": "held"}, "n": {"N": "9"}}},
    )], f"condition-check report rows (location, old image, new image) were {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
