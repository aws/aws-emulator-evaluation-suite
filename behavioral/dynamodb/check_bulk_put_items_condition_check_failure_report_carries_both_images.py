"""bulk-put-items-condition-check-failure-report-carries-both-images."""
from __future__ import annotations

import gzip
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bulk-put-items-condition-check-failure-report-carries-both-images"
GROUP = "bulk-put-items"
SERVICES = ["dynamodb"]

_DONE = {"COMPLETED", "COMPLETED_WITH_ERRORS", "CANCELLED", "FAILED"}
_SEEDED_TAKEN = {"pk": {"S": "taken"}, "origin": {"S": "seed"}}
_SEEDED_GUARDED = {"pk": {"S": "guarded"}, "ver": {"N": "5"}, "origin": {"S": "seed"}}
_RECORDS = [
    {"Item": {"pk": {"S": "taken"}, "origin": {"S": "bulk"}},
     "ConditionExpression": "attribute_not_exists(pk)"},
    {"Item": {"pk": {"S": "fresh"}, "origin": {"S": "bulk"}},
     "ConditionExpression": "attribute_not_exists(pk)"},
    {"Item": {"pk": {"S": "guarded"}, "ver": {"N": "6"}, "origin": {"S": "bulk"}},
     "ConditionExpression": "#v < :next",
     "ExpressionAttributeNames": {"#v": "ver"},
     "ExpressionAttributeValues": {":next": {"N": "6"}}},
    {"Item": {"pk": {"S": "plain"}, "origin": {"S": "bulk"}}},
]


def _tolerate(undo, *gone_codes: str):
    """Teardown calling ``undo``; only the resource's own not-found codes count as already gone."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _empty_and_drop_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _drop_table(ddb, table: str) -> None:
    ddb.delete_table(TableName=table)
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})


def _settle(ctx, ddb, arn: str) -> dict:
    """Poll the bulk operation until it reaches a terminal status, within the check's budget."""
    deadline = time.monotonic() + max(30.0, (ctx.time_left() or 600.0) - 60.0)
    while True:
        desc = ddb.describe_bulk_operation(BulkOperationArn=arn)["BulkOperationDescription"]
        if desc["BulkOperationStatus"] in _DONE:
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"bulk operation still {desc['BulkOperationStatus']!r} at deadline")
        time.sleep(2)


def _stop_and_settle(ctx, ddb, arn: str) -> None:
    """Cleanup: cancel a run still in progress, then wait until it is terminal."""
    desc = ddb.describe_bulk_operation(BulkOperationArn=arn)["BulkOperationDescription"]
    if desc["BulkOperationStatus"] == "IN_PROGRESS":
        ddb.cancel_bulk_operation(BulkOperationArn=arn)
    _settle(ctx, ddb, arn)


def _report_rows(s3, bucket: str, prefix: str, folder: str) -> list:
    """Every JSON line of the gzip report files under ``prefix`` whose key has ``/folder/``."""
    rows = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        for obj in page.get("Contents", []):
            if f"/{folder}/" not in obj["Key"]:
                continue
            body = s3.get_object(Bucket=bucket, Key=obj["Key"])["Body"].read()
            rows += [json.loads(line) for line in gzip.decompress(body).splitlines() if line]
    return rows


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """A bulk record whose own condition fails is skipped, left out of FailedItemCount, and reported
    in the CONDITION_CHECK_FAILURE output with the attempted and the stored image side by side.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/BulkPutItems.Format.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/BulkPutItems.Output.html
    """
    ddb = ctx.client("dynamodb")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-bpcc-").lower()[:63]
    table = ctx.unique_name("sim2real-bpcc-")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    placement = {}
    # CreateBucket in us-east-1 takes no LocationConstraint; every other Region needs one.
    if ctx.region != "us-east-1":
        placement["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **placement)
    ctx.on_cleanup(_tolerate(lambda: _empty_and_drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": tag})

    ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST", Tags=tag,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
    )
    ctx.on_cleanup(_tolerate(lambda: _drop_table(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    ddb.put_item(TableName=table, Item=_SEEDED_TAKEN)
    ddb.put_item(TableName=table, Item=_SEEDED_GUARDED)

    source_key = "input/records.json"
    s3.put_object(Bucket=bucket, Key=source_key,
                  Body="".join(json.dumps(r) + "\n" for r in _RECORDS).encode())

    started = ddb.start_bulk_put_items(
        TableName=table,
        InputS3Configuration={"S3Bucket": bucket, "S3KeyPrefix": "input/",
                              "InputFormat": "DYNAMODB_JSON"},
        OutputS3Configuration={"S3Bucket": bucket, "S3KeyPrefix": "report",
                               "OutputType": ["ERROR", "CONDITION_CHECK_FAILURE"]},
    )
    arn = started["BulkOperationDescription"]["BulkOperationArn"]
    ctx.on_cleanup(_tolerate(lambda op=arn: _stop_and_settle(ctx, ddb, op),
                             "ResourceNotFoundException"))

    final = _settle(ctx, ddb, arn)
    outcome = (final["BulkOperationStatus"], final.get("FailedItemCount"),
               final.get("ProcessedItemCount"))
    assert outcome == ("COMPLETED", 0, len(_RECORDS)), (
        f"(status, FailedItemCount, ProcessedItemCount) was {outcome!r}; a skipped condition is "
        f"no failed item, so expected ('COMPLETED', 0, {len(_RECORDS)})"
    )

    stored = {}
    for page in ddb.get_paginator("scan").paginate(TableName=table, ConsistentRead=True):
        for item in page["Items"]:
            stored[item["pk"]["S"]] = item
    expected = {
        "taken": _SEEDED_TAKEN,
        "fresh": _RECORDS[1]["Item"],
        "guarded": _RECORDS[2]["Item"],
        "plain": _RECORDS[3]["Item"],
    }
    assert stored == expected, f"the table holds {stored!r} after the run, expected {expected!r}"

    skipped = _report_rows(s3, bucket, "report", "condition-check-failures")
    assert len(skipped) == 1, f"the condition-check report holds {len(skipped)} rows: {skipped!r}"
    row = skipped[0]
    where = row.get("itemLocation")
    assert where == {"inputSourceArn": f"arn:aws:s3:::{bucket}/{source_key}", "itemIndex": 0}, (
        f"the skipped record is located at {where!r}, expected index 0 of the input object"
    )
    assert row.get("errorMessages") == ["The conditional request failed"], (
        f"the skipped record's errorMessages are {row.get('errorMessages')!r}"
    )
    images = (row.get("newImage"), row.get("oldImage"))
    assert images == ({"Item": _RECORDS[0]["Item"]}, {"Item": _SEEDED_TAKEN}), (
        f"(newImage, oldImage) of the skipped record were {images!r}, expected the attempted item "
        f"and the seeded one"
    )

    errors = _report_rows(s3, bucket, "report", "errors")
    assert errors == [], f"a run with no invalid record produced error rows {errors!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
