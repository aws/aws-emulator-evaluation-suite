"""bulk-put-items-condition-failures-skip-records-outside-failed-item-count."""
from __future__ import annotations

import gzip
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bulk-put-items-condition-failures-skip-records-outside-failed-item-count"
GROUP = "bulk-put-items"
SERVICES = ["dynamodb", "s3"]

_DONE = ("COMPLETED", "COMPLETED_WITH_ERRORS", "CANCELLED", "FAILED")
_IN = "source/"
_OUT = "report/"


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


def _bound(ctx, cap_s: float) -> float:
    """How long a wait may last: ``cap_s``, trimmed to the runner's remaining time."""
    left = ctx.time_left()
    return cap_s if left is None else max(10.0, min(cap_s, left - 15.0))


def _empty_and_drop_bucket(s3, bucket: str) -> None:
    """Remove every object, then the bucket; a report object landing late is listed again."""
    for attempt in range(6):
        keys = [
            {"Key": o["Key"]}
            for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
            for o in page.get("Contents", [])
        ]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
        try:
            s3.delete_bucket(Bucket=bucket)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "BucketNotEmpty" or attempt == 5:
                raise
        time.sleep(2 * (attempt + 1))


def _drop_table(ddb, name: str, budget_s: float) -> None:
    """Delete ``name`` and wait until it is gone; an ending bulk operation may still hold it."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        try:
            ddb.delete_table(TableName=name)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ResourceInUseException" or time.monotonic() > deadline:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 10.0)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )


def _settle_operation(ddb, arn: str, budget_s: float) -> None:
    """Cancel ``arn`` if it is still running, then wait for a terminal status."""
    desc = ddb.describe_bulk_operation(BulkOperationArn=arn)["BulkOperationDescription"]
    if desc["BulkOperationStatus"] in _DONE:
        return
    ddb.cancel_bulk_operation(BulkOperationArn=arn)
    _wait_terminal(ddb, arn, budget_s)


def _wait_terminal(ddb, arn: str, budget_s: float) -> dict:
    """Read DescribeBulkOperation, backing off from 2 s, until the operation is terminal."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        desc = ddb.describe_bulk_operation(BulkOperationArn=arn)["BulkOperationDescription"]
        if desc["BulkOperationStatus"] in _DONE:
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(
                f"bulk operation still {desc['BulkOperationStatus']!r} after {budget_s:.0f}s"
            )
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _report(s3, bucket: str) -> tuple[list, list, list]:
    """(manifest rows, condition-check-failure records, error records) under the output prefix."""
    manifest, skipped, errors = [], [], []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=_OUT):
        for obj in page.get("Contents", []):
            key = obj["Key"]
            body = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
            if key.endswith("manifest-files.json"):
                manifest += [json.loads(line) for line in body.decode().splitlines() if line]
                continue
            if "/condition-check-failures/" in key:
                into = skipped
            elif "/errors/" in key:
                into = errors
            else:
                continue
            text = gzip.decompress(body).decode() if key.endswith(".gz") else body.decode()
            into += [json.loads(line) for line in text.splitlines() if line]
    return manifest, skipped, errors


def _await_report(s3, bucket: str, budget_s: float) -> tuple[list, list, list]:
    """Re-read the report until its manifest and condition-check-failure records are listed."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        manifest, skipped, errors = _report(s3, bucket)
        if manifest and skipped:
            return manifest, skipped, errors
        if time.monotonic() > deadline:
            raise AssertionError(
                f"after {budget_s:.0f}s the report under {_OUT!r} lists {len(manifest)} manifest "
                f"rows and {len(skipped)} condition-check-failure records; expected both present"
            )
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _read(ddb, table: str, pk: str):
    return ddb.get_item(TableName=table, Key={"id": {"S": pk}}, ConsistentRead=True).get("Item")


@tags("axis:negative-delivery", "cap:c2", "cap:c4", "concern:data-plane",
      "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """A bulk put record whose own condition is false is skipped and the run still ends COMPLETED:
    FailedItemCount stays 0, ProcessedItemCount counts every record, the skipped items keep their
    old values and only the condition-check-failure report lists them.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/BulkPutItems.Output.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/BulkPutItems.Format.html
    """
    ddb = ctx.client("dynamodb")
    s3 = ctx.client("s3")
    table = ctx.unique_name("sim2real-bpcond-")
    bucket = ctx.unique_name("sim2real-bpcond-").lower()[:63]

    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _empty_and_drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )

    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_table(ddb, table, _bound(ctx, 240.0)))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )

    seeded = {
        "taken": {"id": {"S": "taken"}, "ver": {"N": "1"}, "note": {"S": "original"}},
        "older": {"id": {"S": "older"}, "ver": {"N": "5"}, "note": {"S": "original"}},
        "newer": {"id": {"S": "newer"}, "ver": {"N": "5"}, "note": {"S": "original"}},
    }
    for item in seeded.values():
        ddb.put_item(TableName=table, Item=item)

    guard = "attribute_not_exists(id)"
    newer_than = "#v < :incoming"
    supplied = [
        ({"id": {"S": "fresh"}, "ver": {"N": "1"}, "note": {"S": "inserted"}}, guard, None),
        ({"id": {"S": "taken"}, "ver": {"N": "2"}, "note": {"S": "overwrite"}}, guard, None),
        ({"id": {"S": "older"}, "ver": {"N": "6"}, "note": {"S": "upgraded"}}, newer_than, "6"),
        ({"id": {"S": "newer"}, "ver": {"N": "3"}, "note": {"S": "downgrade"}}, newer_than, "3"),
        ({"id": {"S": "plain"}, "ver": {"N": "1"}, "note": {"S": "unconditional"}}, None, None),
    ]
    lines = []
    for item, condition, incoming in supplied:
        record = {"Item": item}
        if condition:
            record["ConditionExpression"] = condition
        if incoming:
            record["ExpressionAttributeNames"] = {"#v": "ver"}
            record["ExpressionAttributeValues"] = {":incoming": {"N": incoming}}
        lines.append(json.dumps(record, separators=(",", ":")))
    source_key = f"{_IN}part-0.json"
    s3.put_object(Bucket=bucket, Key=source_key, Body=("\n".join(lines) + "\n").encode())

    started = ddb.start_bulk_put_items(
        TableName=table,
        InputS3Configuration={
            "S3Bucket": bucket, "S3KeyPrefix": _IN,
            "InputFormat": "DYNAMODB_JSON", "InputCompressionType": "NONE",
        },
        OutputS3Configuration={
            "S3Bucket": bucket, "S3KeyPrefix": _OUT,
            "OutputType": ["ERROR", "CONDITION_CHECK_FAILURE"],
        },
    )["BulkOperationDescription"]
    arn = started["BulkOperationArn"]
    ctx.on_cleanup(lambda a=arn: _settle_operation(ddb, a, _bound(ctx, 300.0)))

    done = _wait_terminal(ddb, arn, _bound(ctx, 900.0))
    assert done["BulkOperationStatus"] == "COMPLETED", (
        f"a run whose only refusals are condition checks ended {done['BulkOperationStatus']!r} "
        f"(failure code {done.get('FailureCode')!r}), expected 'COMPLETED'"
    )
    assert done.get("FailedItemCount") == 0, (
        f"FailedItemCount is {done.get('FailedItemCount')!r}; two condition-check failures must "
        f"not be counted there"
    )
    assert done.get("ProcessedItemCount") == len(supplied), (
        f"ProcessedItemCount is {done.get('ProcessedItemCount')!r}, expected all "
        f"{len(supplied)} records read, the two condition-check failures included"
    )

    want = {
        "fresh": supplied[0][0],
        "taken": seeded["taken"],
        "older": supplied[2][0],
        "newer": seeded["newer"],
        "plain": supplied[4][0],
    }
    for pk, item in want.items():
        got = _read(ddb, table, pk)
        assert got == item, f"item {pk!r} reads back as {got!r}, expected {item!r}"
    scanned = ddb.scan(TableName=table, Select="COUNT", ConsistentRead=True)["Count"]
    assert scanned == len(want), f"the table holds {scanned} items, expected {len(want)}"

    manifest, skipped, errors = _await_report(s3, bucket, _bound(ctx, 180.0))
    assert errors == [], f"no record failed validation, yet the error report holds {errors!r}"
    rows = [(m.get("inputSourceArn"), m.get("fileProcessingStatus"), m.get("processedRanges"))
            for m in manifest]
    assert rows == [(f"arn:aws:s3:::{bucket}/{source_key}", "FULLY_PROCESSED",
                     [[0, len(supplied) - 1]])], f"the manifest records {rows!r}"
    located = sorted(
        (r.get("itemLocation", {}).get("itemIndex"), r.get("itemLocation", {}).get("inputSourceArn"))
        for r in skipped
    )
    assert located == [(1, f"arn:aws:s3:::{bucket}/{source_key}"),
                       (3, f"arn:aws:s3:::{bucket}/{source_key}")], (
        f"the condition-check-failure report locates {located!r}, expected records 1 and 3"
    )
    images = sorted(
        ((r.get("oldImage"), r.get("newImage")) for r in skipped),
        key=lambda row: json.dumps(row, sort_keys=True),
    )
    expect = sorted(
        [({"Item": seeded["newer"]}, {"Item": supplied[3][0]}),
         ({"Item": seeded["taken"]}, {"Item": supplied[1][0]})],
        key=lambda row: json.dumps(row, sort_keys=True),
    )
    assert images == expect, (
        f"the condition-check-failure records carry images {images!r}, expected {expect!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
