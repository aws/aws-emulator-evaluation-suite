"""bulk-put-items-unknown-output-type-rejected."""
from __future__ import annotations

import gzip
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bulk-put-items-unknown-output-type-rejected"
GROUP = "bulk-put-items"
SERVICES = ["dynamodb"]

_OVER = {"COMPLETED", "COMPLETED_WITH_ERRORS", "CANCELLED", "FAILED"}
_UNKNOWN_TYPE = "SKIPPED_ITEMS"
_OCCUPANT = {"pk": {"S": "occupied"}, "src": {"S": "original"}}
_FEED = [
    {"Item": {"pk": {"S": "occupied"}, "src": {"S": "feed"}},
     "ConditionExpression": "attribute_not_exists(pk)"},
    {"Item": {"src": {"S": "no-key"}}},
    {"Item": {"pk": {"S": "vacant"}, "src": {"S": "feed"}}},
]


def _undo_unless_gone(fn, *gone_codes: str):
    """Teardown around ``fn``: only the listed not-found codes are swallowed."""

    def teardown() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return teardown


def _empty_bucket_then_delete(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        listed = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if listed:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": listed, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _table_gone(ddb, table: str) -> None:
    ddb.delete_table(TableName=table)
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})


def _await_over(ctx, ddb, arn: str) -> dict:
    """Read the bulk operation until it ends; raises if the check's budget runs out first."""
    until = time.monotonic() + max(30.0, (ctx.time_left() or 600.0) - 60.0)
    while True:
        view = ddb.describe_bulk_operation(BulkOperationArn=arn)["BulkOperationDescription"]
        if view["BulkOperationStatus"] in _OVER:
            return view
        if time.monotonic() > until:
            raise AssertionError(f"bulk operation stuck at {view['BulkOperationStatus']!r}")
        time.sleep(2)


def _finish(ctx, ddb, arn: str) -> None:
    """Cleanup: cancel an in-progress run, then wait until it has ended."""
    view = ddb.describe_bulk_operation(BulkOperationArn=arn)["BulkOperationDescription"]
    if view["BulkOperationStatus"] == "IN_PROGRESS":
        ddb.cancel_bulk_operation(BulkOperationArn=arn)
    _await_over(ctx, ddb, arn)


def _launch(ctx, ddb, request: dict) -> dict:
    """Start a bulk put; its end-wait is registered at once so no later failure strands it."""
    desc = ddb.start_bulk_put_items(**request)["BulkOperationDescription"]
    ctx.on_cleanup(_undo_unless_gone(lambda a=desc["BulkOperationArn"]: _finish(ctx, ddb, a),
                                     "ResourceNotFoundException"))
    return desc


def _refused(fn) -> tuple:
    """(code, message) of the refusal ``fn`` meets; if it is accepted this raises with the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was accepted: {answer!r}")


def _report(s3, bucket: str, prefix: str, folder: str) -> list:
    rows = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        for obj in page.get("Contents", []):
            if f"/{folder}/" in obj["Key"]:
                blob = s3.get_object(Bucket=bucket, Key=obj["Key"])["Body"].read()
                rows += [json.loads(x) for x in gzip.decompress(blob).splitlines() if x]
    return rows


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """StartBulkPutItems refuses an OutputType outside ERROR and CONDITION_CHECK_FAILURE and writes
    nothing; CONDITION_CHECK_FAILURE alone reports the skipped record and writes no error report.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/BulkPutItems.Requesting.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/BulkPutItems.Output.html
    """
    ddb = ctx.client("dynamodb")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-bpout-").lower()[:63]
    table = ctx.unique_name("sim2real-bpout-")
    ours = [{"Key": "sim2real", "Value": CHECK}]

    placement = {}
    # CreateBucket in us-east-1 takes no LocationConstraint; every other Region needs one.
    if ctx.region != "us-east-1":
        placement["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **placement)
    ctx.on_cleanup(_undo_unless_gone(lambda: _empty_bucket_then_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": ours})

    ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST", Tags=ours,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
    )
    ctx.on_cleanup(_undo_unless_gone(lambda: _table_gone(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    ddb.put_item(TableName=table, Item=_OCCUPANT)

    feed_key = "in/feed.json"
    s3.put_object(Bucket=bucket, Key=feed_key,
                  Body="".join(json.dumps(r) + "\n" for r in _FEED).encode())

    def request(*kinds: str) -> dict:
        return {
            "TableName": table,
            "InputS3Configuration": {"S3Bucket": bucket, "S3KeyPrefix": "in/",
                                     "InputFormat": "DYNAMODB_JSON"},
            "OutputS3Configuration": {"S3Bucket": bucket, "S3KeyPrefix": "rep",
                                      "OutputType": list(kinds)},
        }

    got = _refused(lambda: _launch(ctx, ddb, request(_UNKNOWN_TYPE)))
    want = (
        "ValidationException",
        f"1 validation error detected: Value '[{_UNKNOWN_TYPE}]' at "
        f"'outputS3Configuration.outputType' failed to satisfy constraint: Member must satisfy "
        f"constraint: [Member must satisfy enum value set: [ERROR, CONDITION_CHECK_FAILURE]]",
    )
    assert got == want, f"an unknown OutputType was refused with {got!r}, expected {want!r}"

    vacant = ddb.get_item(TableName=table, Key={"pk": {"S": "vacant"}}, ConsistentRead=True)
    assert "Item" not in vacant, f"the refused request still wrote {vacant['Item']!r}"

    op = _launch(ctx, ddb, request("CONDITION_CHECK_FAILURE"))
    done = _await_over(ctx, ddb, op["BulkOperationArn"])
    tally = (done["BulkOperationStatus"], done.get("FailedItemCount"),
             done.get("ProcessedItemCount"))
    assert tally == ("COMPLETED_WITH_ERRORS", 1, len(_FEED)), (
        f"(status, FailedItemCount, ProcessedItemCount) was {tally!r}, "
        f"expected ('COMPLETED_WITH_ERRORS', 1, {len(_FEED)})"
    )

    occupant = ddb.get_item(TableName=table, Key={"pk": {"S": "occupied"}},
                            ConsistentRead=True).get("Item")
    assert occupant == _OCCUPANT, f"the insert-only record overwrote the occupant: {occupant!r}"
    filled = ddb.get_item(TableName=table, Key={"pk": {"S": "vacant"}},
                          ConsistentRead=True).get("Item")
    assert filled == _FEED[2]["Item"], f"the unconditional record reads {filled!r}"

    skipped = _report(s3, bucket, "rep", "condition-check-failures")
    spots = [r.get("itemLocation") for r in skipped]
    assert spots == [{"inputSourceArn": f"arn:aws:s3:::{bucket}/{feed_key}", "itemIndex": 0}], (
        f"the condition-check report locates {spots!r}, expected only record 0"
    )
    failures = _report(s3, bucket, "rep", "errors")
    assert failures == [], f"a CONDITION_CHECK_FAILURE-only run wrote error rows {failures!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
