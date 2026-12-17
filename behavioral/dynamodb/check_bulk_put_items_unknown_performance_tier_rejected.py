"""bulk-put-items-unknown-performance-tier-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bulk-put-items-unknown-performance-tier-rejected"
GROUP = "bulk-put-items"
SERVICES = ["dynamodb"]

_END_STATES = {"COMPLETED", "COMPLETED_WITH_ERRORS", "CANCELLED", "FAILED"}
_BOGUS_TIER = "TURBO"
_PAYLOAD = [{"Item": {"pk": {"S": f"tier-{c}"}, "tag": {"S": c * 2}}} for c in "xyz"]


def _skip_gone(step, *gone: str):
    """Teardown running ``step``; it returns quietly only on the ``gone`` not-found codes."""

    def wrapped() -> None:
        try:
            step()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return wrapped


def _wipe_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        doomed = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if doomed:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _delete_table_and_wait(ddb, table: str) -> None:
    ddb.delete_table(TableName=table)
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})


def _wait_end(ctx, ddb, arn: str) -> dict:
    """Poll DescribeBulkOperation to a terminal status inside the check's remaining budget."""
    cutoff = time.monotonic() + max(30.0, (ctx.time_left() or 600.0) - 60.0)
    while True:
        seen = ddb.describe_bulk_operation(BulkOperationArn=arn)["BulkOperationDescription"]
        if seen["BulkOperationStatus"] in _END_STATES:
            return seen
        if time.monotonic() > cutoff:
            raise AssertionError(f"bulk operation still {seen['BulkOperationStatus']!r}")
        time.sleep(2)


def _cancel_then_wait(ctx, ddb, arn: str) -> None:
    """Cleanup: cancel the run when it is in progress, then wait for its terminal status."""
    seen = ddb.describe_bulk_operation(BulkOperationArn=arn)["BulkOperationDescription"]
    if seen["BulkOperationStatus"] == "IN_PROGRESS":
        ddb.cancel_bulk_operation(BulkOperationArn=arn)
    _wait_end(ctx, ddb, arn)


def _start(ctx, ddb, request: dict) -> dict:
    """Start a bulk put and register the wait for its end before anything else can fail."""
    desc = ddb.start_bulk_put_items(**request)["BulkOperationDescription"]
    ctx.on_cleanup(_skip_gone(lambda a=desc["BulkOperationArn"]: _cancel_then_wait(ctx, ddb, a),
                              "ResourceNotFoundException"))
    return desc


def _refusal(fn) -> tuple:
    """(code, message) ``fn`` was refused with; a call that succeeds raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was accepted, answering {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """StartBulkPutItems refuses a PerformanceTier outside STANDARD and ACCELERATED and writes
    nothing; the same request at ACCELERATED starts, reports that tier and loads every item.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_StartBulkPutItems.html
    """
    ddb = ctx.client("dynamodb")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-bptier-").lower()[:63]
    table = ctx.unique_name("sim2real-bptier-")
    owner_tag = [{"Key": "sim2real", "Value": CHECK}]

    placement = {}
    # CreateBucket in us-east-1 takes no LocationConstraint; every other Region needs one.
    if ctx.region != "us-east-1":
        placement["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **placement)
    ctx.on_cleanup(_skip_gone(lambda: _wipe_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": owner_tag})

    ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST", Tags=owner_tag,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
    )
    ctx.on_cleanup(_skip_gone(lambda: _delete_table_and_wait(ddb, table),
                              "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    s3.put_object(Bucket=bucket, Key="feed/items.json",
                  Body="".join(json.dumps(p) + "\n" for p in _PAYLOAD).encode())
    request = {
        "TableName": table,
        "InputS3Configuration": {"S3Bucket": bucket, "S3KeyPrefix": "feed/",
                                 "InputFormat": "DYNAMODB_JSON"},
        "OutputS3Configuration": {"S3Bucket": bucket, "S3KeyPrefix": "log",
                                  "OutputType": ["ERROR"]},
    }

    got = _refusal(lambda: _start(ctx, ddb, {**request, "PerformanceTier": _BOGUS_TIER}))
    want = (
        "ValidationException",
        f"1 validation error detected: Value '{_BOGUS_TIER}' at 'performanceTier' failed to "
        f"satisfy constraint: Member must satisfy enum value set: [ACCELERATED, STANDARD]",
    )
    assert got == want, f"an unknown PerformanceTier was refused with {got!r}, expected {want!r}"

    present = ddb.scan(TableName=table, ConsistentRead=True)["Items"]
    assert present == [], f"the refused request still wrote {present!r} to the table"

    fast = _start(ctx, ddb, {**request, "PerformanceTier": "ACCELERATED"})
    assert fast.get("PerformanceTier") == "ACCELERATED", (
        f"the ACCELERATED start answered PerformanceTier {fast.get('PerformanceTier')!r}"
    )
    ended = _wait_end(ctx, ddb, fast["BulkOperationArn"])
    verdict = (ended["BulkOperationStatus"], ended.get("PerformanceTier"),
               ended.get("ProcessedItemCount"))
    assert verdict == ("COMPLETED", "ACCELERATED", len(_PAYLOAD)), (
        f"(status, PerformanceTier, ProcessedItemCount) was {verdict!r}, "
        f"expected ('COMPLETED', 'ACCELERATED', {len(_PAYLOAD)})"
    )

    loaded = {}
    for page in ddb.get_paginator("scan").paginate(TableName=table, ConsistentRead=True):
        loaded.update({i["pk"]["S"]: i for i in page["Items"]})
    expected = {p["Item"]["pk"]["S"]: p["Item"] for p in _PAYLOAD}
    assert loaded == expected, f"after the ACCELERATED run the table holds {loaded!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
