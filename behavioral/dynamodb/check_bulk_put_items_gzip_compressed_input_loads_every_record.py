"""bulk-put-items-gzip-compressed-input-loads-every-record."""
from __future__ import annotations

import base64
import gzip
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bulk-put-items-gzip-compressed-input-loads-every-record"
GROUP = "bulk-operations"
SERVICES = ["dynamodb"]

_RUN_CAP_S = 1500.0
_INPUT = "gz-in/"
_REPORT = "gz-report/"
_ENDED = {"COMPLETED", "COMPLETED_WITH_ERRORS", "CANCELLED", "FAILED"}

# Each object is one gzip member holding DynamoDB JSON lines.
_OBJECTS = {
    "gz-in/batch-1.json.gz": [
        {"id": {"S": "gz-001"}, "score": {"N": "41"}, "note": {"S": "plain text"}},
        {"id": {"S": "gz-002"}, "blob": {"B": "AAEC/w=="}, "tags": {"SS": ["red", "blue"]}},
    ],
    "gz-in/batch-2.json.gz": [
        {"id": {"S": "gz-003"}, "doc": {"M": {"n": {"N": "-0.5"}, "ok": {"BOOL": False}}}},
        {"id": {"S": "gz-004"}, "list": {"L": [{"NULL": True}, {"S": "x"}]},
         "nums": {"NS": ["1", "2"]}},
    ],
}


def _as_read(value):
    """An item in the form a read returns it: base64 binary decoded, sets order-free."""
    if isinstance(value, dict) and len(value) == 1:
        (kind, inner), = value.items()
        if kind == "B" and isinstance(inner, str):
            return {"B": base64.b64decode(inner)}
        if kind in ("SS", "NS"):
            return {kind: sorted(inner)}
        if kind == "M":
            return {"M": {k: _as_read(v) for k, v in inner.items()}}
        if kind == "L":
            return {"L": [_as_read(v) for v in inner]}
        return value
    return {k: _as_read(v) for k, v in value.items()}


def _budget(ctx, cap_s: float) -> float:
    """``cap_s`` bounded by the runner's remaining time, never under 10 s."""
    left = ctx.time_left()
    return cap_s if left is None else max(10.0, min(cap_s, left - 10.0))


def _drop_bucket(s3, bucket: str) -> None:
    """Remove every object of ``bucket`` and then the bucket; a late report write is retried."""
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
    """Delete ``table``, backing off while a winding-down bulk operation still holds it."""
    for attempt in range(8):
        try:
            ddb.delete_table(TableName=table)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ResourceInUseException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 16))


def _status(ddb, arn: str) -> dict:
    return ddb.describe_bulk_operation(BulkOperationArn=arn)["BulkOperationDescription"]


def _end_operation(ddb, arn: str) -> None:
    """Cancel the operation if it is still running and wait until it reaches an end state."""
    desc = _status(ddb, arn)
    if desc["BulkOperationStatus"] in _ENDED:
        return
    if desc["BulkOperationStatus"] != "CANCELLING":
        ddb.cancel_bulk_operation(BulkOperationArn=arn)
    deadline = time.monotonic() + 60
    while _status(ddb, arn)["BulkOperationStatus"] not in _ENDED:
        if time.monotonic() > deadline:
            raise AssertionError("the bulk operation did not end within 60 s of cancelling it")
        time.sleep(2)


def _until_ended(ddb, arn: str, budget_s: float) -> dict:
    """Read the operation until its status is an end state."""
    deadline = time.monotonic() + budget_s
    while True:
        desc = _status(ddb, arn)
        if desc["BulkOperationStatus"] in _ENDED:
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(
                f"bulk operation still {desc['BulkOperationStatus']!r} after {budget_s:.0f} s"
            )
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A bulk put declared GZIP decompresses each staged gzip object and writes every record
    as an item with all its attribute types intact; its input byte total is the stored size.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/BulkPutItems.Requesting.html
    """
    ddb = ctx.client("dynamodb")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-bpgz-")
    table = ctx.unique_name("sim2real-bpgz-")

    location = {}
    # Every Region but us-east-1 needs its name as the bucket's LocationConstraint.
    if ctx.region != "us-east-1":
        location["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **location)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    packed_total = 0
    for key, records in _OBJECTS.items():
        text = "".join(json.dumps({"Item": r}) + "\n" for r in records).encode()
        packed = gzip.compress(text, mtime=0)
        assert packed[:2] == b"\x1f\x8b" and packed != text, "the staged object is not gzip"
        packed_total += len(packed)
        s3.put_object(Bucket=bucket, Key=key, Body=packed)
    wanted = {r["id"]["S"]: r for records in _OBJECTS.values() for r in records}

    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_table(ddb, table))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )

    started = ddb.start_bulk_put_items(
        TableName=table,
        InputS3Configuration={
            "S3Bucket": bucket,
            "S3KeyPrefix": _INPUT,
            "InputFormat": "DYNAMODB_JSON",
            "InputCompressionType": "GZIP",
        },
        OutputS3Configuration={"S3Bucket": bucket, "S3KeyPrefix": _REPORT,
                               "OutputType": ["ERROR"]},
    )["BulkOperationDescription"]
    arn = started["BulkOperationArn"]
    ctx.on_cleanup(lambda op=arn: _end_operation(ddb, op))

    done = _until_ended(ddb, arn, _budget(ctx, _RUN_CAP_S))
    assert done["BulkOperationStatus"] == "COMPLETED", (
        f"the GZIP run ended {done['BulkOperationStatus']!r}, failure "
        f"{done.get('FailureCode')!r}: {done.get('FailureMessage')!r}"
    )
    assert done["InputS3Configuration"]["InputCompressionType"] == "GZIP", (
        f"the operation reads back compression "
        f"{done['InputS3Configuration'].get('InputCompressionType')!r}"
    )
    assert (done["ProcessedItemCount"], done["FailedItemCount"]) == (len(wanted), 0), (
        f"processed/failed records {(done['ProcessedItemCount'], done['FailedItemCount'])!r}, "
        f"staged {len(wanted)} valid records"
    )
    assert done["ProcessedInputBytes"] == done["TotalInputBytes"], (
        f"a completed run processed {done['ProcessedInputBytes']!r} of "
        f"{done['TotalInputBytes']!r} input bytes"
    )
    assert done["TotalInputBytes"] == packed_total, (
        f"total input bytes {done['TotalInputBytes']!r}, the staged gzip objects hold {packed_total}"
    )

    for key, item in wanted.items():
        got = ddb.get_item(TableName=table, Key={"id": {"S": key}}, ConsistentRead=True).get("Item")
        assert got is not None and _as_read(got) == _as_read(item), (
            f"item {key!r} reads back as {got!r}, staged {item!r}"
        )
    count = ddb.scan(TableName=table, Select="COUNT", ConsistentRead=True)["Count"]
    assert count == len(wanted), f"the table holds {count} items after the run, staged {len(wanted)}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
