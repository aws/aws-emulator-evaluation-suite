"""bulk-put-items-insert-only-record-over-existing-item-rejected."""
from __future__ import annotations

import gzip
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bulk-put-items-insert-only-record-over-existing-item-rejected"
GROUP = "bulk-operations"
SERVICES = ["dynamodb"]

_RUN_WAIT_S = 600.0
_FINAL = ("COMPLETED", "COMPLETED_WITH_ERRORS", "CANCELLED", "FAILED")
_SOURCE_KEY = "source/batch.json"
_REPORT_PREFIX = "reports"

_PRIOR = {
    "guarded": {"pk": {"S": "guarded"}, "note": {"S": "written-before"}, "rev": {"N": "1"}},
    "overwritten": {"pk": {"S": "overwritten"}, "note": {"S": "written-before"}, "rev": {"N": "1"}},
}
_INCOMING = {
    "guarded": {"pk": {"S": "guarded"}, "note": {"S": "from-bulk"}, "rev": {"N": "2"}},
    "brand-new": {"pk": {"S": "brand-new"}, "note": {"S": "from-bulk"}, "rev": {"N": "2"}},
    "overwritten": {"pk": {"S": "overwritten"}, "note": {"S": "from-bulk"}, "rev": {"N": "2"}},
}


def _within(ctx, cap_s: float) -> float:
    """Seconds a wait may take: ``cap_s``, cut to the runner's remaining time less a margin."""
    left = ctx.time_left()
    return cap_s if left is None else max(10.0, min(cap_s, left - 15.0))


def _empty_and_drop(s3, bucket: str) -> None:
    """Remove every object in ``bucket``, then the bucket; a vanished bucket is already gone."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _drop_table(ddb, table: str) -> None:
    try:
        ddb.delete_table(TableName=table)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 120}
    )


def _settle(ddb, arn: str, budget_s: float) -> dict:
    """Poll the operation until it reports a final status, raising when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        desc = ddb.describe_bulk_operation(BulkOperationArn=arn)["BulkOperationDescription"]
        if desc["BulkOperationStatus"] in _FINAL:
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(
                f"bulk operation still {desc['BulkOperationStatus']!r} after {budget_s:.0f}s"
            )
        time.sleep(2)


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


def _stop(ddb, arn: str, budget_s: float = 120.0) -> None:
    """Cancel the operation unless it already ended, and wait for its final status."""
    desc = ddb.describe_bulk_operation(BulkOperationArn=arn)["BulkOperationDescription"]
    if desc["BulkOperationStatus"] not in _FINAL:
        _cancel(ddb, arn, _FINAL)
    _settle(ddb, arn, budget_s)


def _report_rows(s3, bucket: str, keys: list[str]) -> list[dict]:
    """Every JSON line in the gzip-compressed report objects ``keys``."""
    rows = []
    for key in keys:
        raw = gzip.decompress(s3.get_object(Bucket=bucket, Key=key)["Body"].read())
        rows.extend(json.loads(line) for line in raw.decode().splitlines() if line.strip())
    return rows


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A bulk record guarded by attribute_not_exists(pk) over an existing item is skipped and reported
    with both images, while a new key under the same guard and an unguarded overwrite are written.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/BulkPutItems.Format.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/BulkPutItems.Output.html
    """
    ddb = ctx.client("dynamodb")
    s3 = ctx.client("s3")
    table = ctx.unique_name("sim2real-bpcond-")
    bucket = ctx.unique_name("sim2real-bpcond-")

    # S3 refuses a LocationConstraint naming us-east-1, its default Region.
    placement = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=bucket, **placement)
    ctx.on_cleanup(lambda: _empty_and_drop(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_table(ddb, table))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    for item in _PRIOR.values():
        ddb.put_item(TableName=table, Item=item)

    insert_only = "attribute_not_exists(pk)"
    records = [
        {"Item": _INCOMING["guarded"], "ConditionExpression": insert_only},
        {"Item": _INCOMING["brand-new"], "ConditionExpression": insert_only},
        {"Item": _INCOMING["overwritten"]},
    ]
    body = "".join(json.dumps(r) + "\n" for r in records)
    s3.put_object(Bucket=bucket, Key=_SOURCE_KEY, Body=body.encode())

    started = ddb.start_bulk_put_items(
        TableName=table,
        InputS3Configuration={
            "S3Bucket": bucket, "S3KeyPrefix": _SOURCE_KEY, "InputFormat": "DYNAMODB_JSON",
        },
        OutputS3Configuration={
            "S3Bucket": bucket, "S3KeyPrefix": _REPORT_PREFIX,
            "OutputType": ["ERROR", "CONDITION_CHECK_FAILURE"],
        },
    )
    arn = started["BulkOperationDescription"]["BulkOperationArn"]
    ctx.on_cleanup(lambda op=arn: _stop(ddb, op))

    done = _settle(ddb, arn, _within(ctx, _RUN_WAIT_S))
    summary = (done["BulkOperationStatus"], done.get("ProcessedItemCount"), done.get("FailedItemCount"))
    assert summary == ("COMPLETED", 3, 0), (
        f"status, processed and failed counts were {summary!r}; a skipped condition is no failure, "
        f"expected ('COMPLETED', 3, 0); failure code {done.get('FailureCode')!r}"
    )

    stored = {
        key: ddb.get_item(TableName=table, Key={"pk": {"S": key}}, ConsistentRead=True).get("Item")
        for key in _INCOMING
    }
    assert stored["guarded"] == _PRIOR["guarded"], (
        f"the guarded key reads back as {stored['guarded']!r}; the existing item must survive"
    )
    assert stored["brand-new"] == _INCOMING["brand-new"], (
        f"the new key under the same guard reads back as {stored['brand-new']!r}"
    )
    assert stored["overwritten"] == _INCOMING["overwritten"], (
        f"the unguarded record over an existing key reads back as {stored['overwritten']!r}"
    )

    keys = [
        obj["Key"]
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=_REPORT_PREFIX)
        for obj in page.get("Contents", [])
    ]
    skipped = [k for k in keys if "/condition-check-failures/" in k]
    errored = [k for k in keys if "/errors/" in k]
    assert errored == [], f"a run with no invalid record wrote error reports {len(errored)}"
    rows = _report_rows(s3, bucket, skipped)
    assert len(rows) == 1, f"the condition-check report holds {len(rows)} rows, expected 1: {rows!r}"
    row = rows[0]
    location = row.get("itemLocation")
    assert location == {"inputSourceArn": f"arn:aws:s3:::{bucket}/{_SOURCE_KEY}", "itemIndex": 0}, (
        f"the skipped record is located at {location!r}, expected record 0 of the source object"
    )
    images = (row.get("oldImage"), row.get("newImage"))
    assert images == ({"Item": _PRIOR["guarded"]}, {"Item": _INCOMING["guarded"]}), (
        f"the report pairs old image {row.get('oldImage')!r} with new image {row.get('newImage')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
