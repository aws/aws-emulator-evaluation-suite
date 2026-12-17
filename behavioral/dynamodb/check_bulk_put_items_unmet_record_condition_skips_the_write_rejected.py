"""bulk-put-items-unmet-record-condition-skips-the-write-rejected."""
from __future__ import annotations

import gzip
import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bulk-put-items-unmet-record-condition-skips-the-write-rejected"
GROUP = "bulk-operations"
SERVICES = ["dynamodb"]

_RUN_WAIT_S = 900.0
_SRC = "load/"
_DST = "report/"
_ENDED = ("COMPLETED", "COMPLETED_WITH_ERRORS", "CANCELLED", "FAILED")

# Stored before the run: one key an insert-only record collides with, one a version guard admits.
_HELD = {"pk": {"S": "held"}, "ver": {"N": "5"}, "note": {"S": "original"}}
_STALE = {"pk": {"S": "stale"}, "ver": {"N": "1"}, "note": {"S": "first"}}

_INSERT_HELD = {"pk": {"S": "held"}, "ver": {"N": "6"}, "note": {"S": "intruder"}}
_INSERT_FRESH = {"pk": {"S": "fresh"}, "ver": {"N": "1"}, "note": {"S": "inserted"}}
_GUARDED_STALE = {"pk": {"S": "stale"}, "ver": {"N": "2"}, "note": {"S": "second"}}


def _records() -> list[dict]:
    """Three input records: insert-only on a taken key, insert-only on a free key, a version guard."""
    guard = {
        "ConditionExpression": "#v < :next",
        "ExpressionAttributeNames": {"#v": "ver"},
        "ExpressionAttributeValues": {":next": {"N": "2"}},
    }
    return [
        {"Item": _INSERT_HELD, "ConditionExpression": "attribute_not_exists(pk)"},
        {"Item": _INSERT_FRESH, "ConditionExpression": "attribute_not_exists(pk)"},
        {"Item": _GUARDED_STALE, **guard},
    ]


def _bounded(ctx, cap_s: float) -> float:
    """``cap_s``, cut to what the runner still allows this check, never below 10 s."""
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(10.0, min(cap_s, left - 10.0))


def _drop_bucket(s3, bucket: str) -> None:
    """Remove every object, then the bucket; a report object landing late is removed on a retry."""
    for attempt in range(6):
        listed = [
            o["Key"]
            for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
            for o in page.get("Contents", [])
        ]
        for key in listed:
            s3.delete_object(Bucket=bucket, Key=key)
        try:
            s3.delete_bucket(Bucket=bucket)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NoSuchBucket":
                return
            if exc.response["Error"]["Code"] != "BucketNotEmpty" or attempt == 5:
                raise
        time.sleep(2 ** attempt)


def _drop_table(ddb, table: str) -> None:
    """Delete the table; a bulk operation that is still winding down holds it briefly."""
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


def _stop_operation(ddb, arn: str) -> None:
    """Cancel the operation if it is still running and wait until it reports an end status."""
    status = ddb.describe_bulk_operation(BulkOperationArn=arn)["BulkOperationDescription"][
        "BulkOperationStatus"]
    if status in _ENDED:
        return
    if status == "IN_PROGRESS":
        ddb.cancel_bulk_operation(BulkOperationArn=arn)
    for _ in range(40):
        time.sleep(2)
        status = ddb.describe_bulk_operation(BulkOperationArn=arn)["BulkOperationDescription"][
            "BulkOperationStatus"]
        if status in _ENDED:
            return
    raise AssertionError(f"bulk operation still {status!r} after its cancel")


def _await_end(ddb, arn: str, budget_s: float) -> dict:
    """The operation's description once its status is an end status."""
    deadline = time.monotonic() + budget_s
    while True:
        desc = ddb.describe_bulk_operation(BulkOperationArn=arn)["BulkOperationDescription"]
        if desc["BulkOperationStatus"] in _ENDED:
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(
                f"bulk operation still {desc['BulkOperationStatus']!r} after {budget_s:.0f} s"
            )
        time.sleep(2)


def _report_lines(s3, bucket: str, keys: list[str]) -> list[dict]:
    """Every JSON line of the given report objects, which DynamoDB writes gzip-compressed."""
    rows = []
    for key in keys:
        raw = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
        rows.extend(json.loads(line) for line in gzip.decompress(raw).decode().splitlines() if line)
    return rows


@tags("axis:rejection", "cap:c2", "cap:c4", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A bulk put record whose own condition is unmet is skipped, leaving the stored item intact,
    while records whose conditions hold are written; the run still ends COMPLETED with no failed
    items, and the condition-check report carries the skipped record with both item images.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/BulkPutItems.Format.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/BulkPutItems.Output.html
    """
    ddb = ctx.client("dynamodb")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-bulkcond-")
    table = ctx.unique_name("sim2real-bulkcond-")

    placement = {}
    if ctx.region != "us-east-1":
        placement["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **placement)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    records = _records()
    s3.put_object(
        Bucket=bucket, Key=f"{_SRC}records.json",
        Body="".join(json.dumps(r) + "\n" for r in records).encode(),
    )

    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_table(ddb, table))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 120})
    for item in (_HELD, _STALE):
        ddb.put_item(TableName=table, Item=item)

    desc = ddb.start_bulk_put_items(
        ClientToken=str(uuid.uuid4()),
        TableName=table,
        InputS3Configuration={"S3Bucket": bucket, "S3KeyPrefix": _SRC, "InputFormat": "DYNAMODB_JSON"},
        OutputS3Configuration={
            "S3Bucket": bucket, "S3KeyPrefix": _DST,
            "OutputType": ["ERROR", "CONDITION_CHECK_FAILURE"],
        },
    )["BulkOperationDescription"]
    arn = desc["BulkOperationArn"]
    ctx.on_cleanup(lambda op=arn: _stop_operation(ddb, op))

    done = _await_end(ddb, arn, _bounded(ctx, _RUN_WAIT_S))
    outcome = (done["BulkOperationStatus"], done.get("ProcessedItemCount"), done.get("FailedItemCount"))
    assert outcome == ("COMPLETED", 3, 0), (
        f"status, processed and failed counts were {outcome!r} "
        f"({done.get('FailureCode')!r}: {done.get('FailureMessage')!r}); expected COMPLETED, 3, 0"
    )

    stored = {
        k: ddb.get_item(TableName=table, Key={"pk": {"S": k}}, ConsistentRead=True).get("Item")
        for k in ("held", "fresh", "stale")
    }
    assert stored["held"] == _HELD, f"the item the unmet condition protected reads {stored['held']!r}"
    assert stored["fresh"] == _INSERT_FRESH, f"the insert on a free key reads {stored['fresh']!r}"
    assert stored["stale"] == _GUARDED_STALE, f"the admitted version guard left {stored['stale']!r}"

    keys = [
        o["Key"]
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=_DST)
        for o in page.get("Contents", [])
    ]
    errors = [k for k in keys if "/errors/" in k]
    assert errors == [], f"an ERROR report was written for a run with no invalid record: {errors!r}"
    skipped = _report_lines(s3, bucket, [k for k in keys if "/condition-check-failures/" in k])
    assert len(skipped) == 1, f"the condition-check report holds {len(skipped)} rows: {skipped!r}"
    row = skipped[0]
    source = f"arn:{arn.split(':')[1]}:s3:::{bucket}/{_SRC}records.json"
    assert row["itemLocation"] == {"inputSourceArn": source, "itemIndex": 0}, (
        f"the skipped record is located at {row['itemLocation']!r}"
    )
    images = (row.get("oldImage"), row.get("newImage"))
    assert images == ({"Item": _HELD}, {"Item": _INSERT_HELD}), (
        f"the report's old and new images were {images!r}"
    )
    assert row["errorMessages"] == ["The conditional request failed"], (
        f"the skipped record's messages were {row['errorMessages']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
