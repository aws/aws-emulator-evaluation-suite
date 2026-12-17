"""bulk-put-items-failed-count-leaves-out-unmet-conditions."""
from __future__ import annotations

import gzip
import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bulk-put-items-failed-count-leaves-out-unmet-conditions"
GROUP = "bulk-operations"
SERVICES = ["dynamodb"]

_SOURCE_KEY = "feed/part-0.jsonl"
_REPORT_PREFIX = "report/"
_ENDED = ("COMPLETED", "COMPLETED_WITH_ERRORS", "CANCELLED", "FAILED")
_RUN_CAP_S = 1500.0

_HELD = {"id": {"S": "held"}, "note": {"S": "original"}}
_VERSIONED = {"id": {"S": "versioned"}, "rev": {"N": "1"}}
_FRESH = {"id": {"S": "fresh"}, "note": {"S": "unconditional"}}
_CLOBBER = {"id": {"S": "held"}, "note": {"S": "replacement"}}
_NEWCOMER = {"id": {"S": "newcomer"}, "note": {"S": "inserted"}}
_KEYLESS = {"note": {"S": "no partition key"}}
_BUMPED = {"id": {"S": "versioned"}, "rev": {"N": "2"}}

# One input record per line: two conditions that fail or hold on existing items, one insert-only
# record on a new key, one unconditional record, and one record missing its partition key.
_RECORDS = [
    {"Item": _FRESH},
    {"Item": _CLOBBER, "ConditionExpression": "attribute_not_exists(id)"},
    {"Item": _NEWCOMER, "ConditionExpression": "attribute_not_exists(id)"},
    {"Item": _KEYLESS},
    {"Item": _BUMPED, "ConditionExpression": "#r = :was",
     "ExpressionAttributeNames": {"#r": "rev"}, "ExpressionAttributeValues": {":was": {"N": "1"}}},
]


def _wait_cap(ctx, cap_s: float) -> float:
    """Seconds a wait may take: ``cap_s``, cut to what the runner has left minus a margin."""
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(10.0, min(cap_s, left - 15.0))


def _drop_bucket(s3, bucket: str, budget_s: float = 90.0) -> None:
    """Empty and delete ``bucket``; a report object written late sends it round again."""
    deadline = time.monotonic() + budget_s
    while True:
        listed = s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
        try:
            for page in listed:
                for obj in page.get("Contents", []):
                    s3.delete_object(Bucket=bucket, Key=obj["Key"])
            s3.delete_bucket(Bucket=bucket)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NoSuchBucket":
                return
            if code != "BucketNotEmpty" or time.monotonic() > deadline:
                raise
            time.sleep(2)


def _drop_table(ddb, table: str, attempts: int = 8) -> None:
    """Delete ``table``, backing off while a finishing bulk operation still holds it."""
    pause = 1.0
    for attempt in range(attempts):
        try:
            ddb.delete_table(TableName=table)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ResourceInUseException" or attempt == attempts - 1:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 16.0)


def _stop_operation(ddb, arn: str, budget_s: float = 90.0) -> None:
    """Cancel ``arn`` if it is still running, then wait until it has ended."""
    deadline = time.monotonic() + budget_s
    cancelled = False
    while True:
        status = ddb.describe_bulk_operation(BulkOperationArn=arn)[
            "BulkOperationDescription"]["BulkOperationStatus"]
        if status in _ENDED:
            return
        if not cancelled and status != "CANCELLING":
            ddb.cancel_bulk_operation(BulkOperationArn=arn)
            cancelled = True
        if time.monotonic() > deadline:
            raise AssertionError(f"the bulk operation was still {status!r} when cleanup gave up")
        time.sleep(2)


def _await_end(ddb, arn: str, budget_s: float) -> dict:
    """The operation's description once it reports one of the ended statuses."""
    deadline = time.monotonic() + budget_s
    while True:
        desc = ddb.describe_bulk_operation(BulkOperationArn=arn)["BulkOperationDescription"]
        if desc["BulkOperationStatus"] in _ENDED:
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(
                f"the bulk operation had not ended after {budget_s:.0f}s: "
                f"{desc['BulkOperationStatus']!r}"
            )
        time.sleep(2)


def _jsonl(raw: bytes) -> list:
    """Rows of a JSON Lines report object, gunzipped when it is compressed."""
    if raw[:2] == b"\x1f\x8b":
        raw = gzip.decompress(raw)
    return [json.loads(line) for line in raw.decode().splitlines() if line.strip()]


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A bulk put counts only the record missing its key in FailedItemCount: the record whose
    condition is unmet is skipped, left on the table as it was and reported in its own
    condition-check report, while every record read counts in ProcessedItemCount.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/BulkPutItems.Output.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/BulkPutItems.Format.html
    """
    ddb = ctx.client("dynamodb")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-bpcond-")
    table = ctx.unique_name("sim2real-bpcond-")

    placement = {}
    # CreateBucket in us-east-1 takes no LocationConstraint; every other Region needs one.
    if ctx.region != "us-east-1":
        placement["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **placement)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    body = "\n".join(json.dumps(r, separators=(",", ":")) for r in _RECORDS) + "\n"
    s3.put_object(Bucket=bucket, Key=_SOURCE_KEY, Body=body.encode())

    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_table(ddb, table))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 120}
    )
    for seed in (_HELD, _VERSIONED):
        ddb.put_item(TableName=table, Item=seed)

    started = ddb.start_bulk_put_items(
        ClientToken=str(uuid.uuid4()),
        TableName=table,
        InputS3Configuration={"S3Bucket": bucket, "S3KeyPrefix": _SOURCE_KEY,
                              "InputFormat": "DYNAMODB_JSON", "InputCompressionType": "NONE"},
        OutputS3Configuration={"S3Bucket": bucket, "S3KeyPrefix": _REPORT_PREFIX,
                               "OutputType": ["ERROR", "CONDITION_CHECK_FAILURE"]},
    )["BulkOperationDescription"]
    op_arn = started["BulkOperationArn"]
    ctx.on_cleanup(lambda arn=op_arn: _stop_operation(ddb, arn))

    final = _await_end(ddb, op_arn, _wait_cap(ctx, _RUN_CAP_S))
    status = final["BulkOperationStatus"]
    assert status == "COMPLETED_WITH_ERRORS", (
        f"five records with one keyless ended {status!r}: "
        f"{final.get('FailureCode')!r} {final.get('FailureMessage')!r}"
    )
    counted = {"processed": final.get("ProcessedItemCount"), "failed": final.get("FailedItemCount")}
    assert counted == {"processed": 5, "failed": 1}, (
        f"counts were {counted!r}; all five records are read and only the keyless one fails"
    )

    def stored(key: str):
        return ddb.get_item(TableName=table, Key={"id": {"S": key}}, ConsistentRead=True).get("Item")

    assert stored("held") == _HELD, f"the item guarded by an unmet condition became {stored('held')!r}"
    assert stored("versioned") == _BUMPED, (
        f"the item whose version guard held reads {stored('versioned')!r}, expected {_BUMPED!r}"
    )
    assert stored("fresh") == _FRESH, f"the unconditional record reads {stored('fresh')!r}"
    assert stored("newcomer") == _NEWCOMER, f"the insert-only new key reads {stored('newcomer')!r}"
    keys = sorted(i["id"]["S"] for i in ddb.scan(TableName=table, ConsistentRead=True)["Items"])
    assert keys == ["fresh", "held", "newcomer", "versioned"], f"the table holds keys {keys!r}"

    objects = [o["Key"] for page in s3.get_paginator("list_objects_v2").paginate(
        Bucket=bucket, Prefix=_REPORT_PREFIX) for o in page.get("Contents", [])]
    unmet = [k for k in objects if "/condition-check-failures/" in k]
    errors = [k for k in objects if "/errors/" in k]
    assert (len(unmet), len(errors)) == (1, 1), (
        f"{len(unmet)} condition-check and {len(errors)} error report objects among {len(objects)}"
    )
    partition = op_arn.split(":", 2)[1]
    source = f"arn:{partition}:s3:::{bucket}/{_SOURCE_KEY}"
    skipped = _jsonl(s3.get_object(Bucket=bucket, Key=unmet[0])["Body"].read())
    seen = [(r["itemLocation"]["inputSourceArn"], r["itemLocation"].get("itemIndex"),
             r.get("errorMessages"), r.get("oldImage"), r.get("newImage")) for r in skipped]
    want = [(source, 1, ["The conditional request failed"], {"Item": _HELD}, {"Item": _CLOBBER})]
    assert seen == want, f"the condition-check report holds {seen!r}, expected {want!r}"
    failed = _jsonl(s3.get_object(Bucket=bucket, Key=errors[0])["Body"].read())
    seen = [(r["itemLocation"]["inputSourceArn"], r["itemLocation"].get("itemIndex"),
             r.get("errorMessages")) for r in failed]
    want = [(source, 3, ["One or more parameter values were invalid: Missing the key id in the item"])]
    assert seen == want, f"the error report holds {seen!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
