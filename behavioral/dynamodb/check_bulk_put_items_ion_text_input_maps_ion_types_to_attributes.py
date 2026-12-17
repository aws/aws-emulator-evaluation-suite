"""bulk-put-items-ion-text-input-maps-ion-types-to-attributes."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bulk-put-items-ion-text-input-maps-ion-types-to-attributes"
GROUP = "bulk-operations"
SERVICES = ["dynamodb"]

_RUN_WAIT_S = 1500.0
_SOURCE = "ion-src/"
_REPORTS = "ion-out/"
_DONE = {"COMPLETED", "COMPLETED_WITH_ERRORS", "CANCELLED", "FAILED"}

# Each line is a version marker and one Ion struct; beside it, the item a read must return.
_ION_AND_ITEMS = [
    (
        '$ion_1_0 {Item:{code:"ion-1", qty:7., ratio:1.25, live:true, '
        'colors:$dynamodb_SS::["teal","amber"]}}',
        {"code": {"S": "ion-1"}, "qty": {"N": "7"}, "ratio": {"N": "1.25"},
         "live": {"BOOL": True}, "colors": {"SS": ["amber", "teal"]}},
    ),
    (
        '$ion_1_0 {Item:{code:"ion-2", data:{{3q2+7w==}}, '
        'parts:[1., "two", {depth:3.}], meta:{owner:"ops", hot:false}}}',
        {"code": {"S": "ion-2"}, "data": {"B": b"\xde\xad\xbe\xef"},
         "parts": {"L": [{"N": "1"}, {"S": "two"}, {"M": {"depth": {"N": "3"}}}]},
         "meta": {"M": {"owner": {"S": "ops"}, "hot": {"BOOL": False}}}},
    ),
]


def _order_free(attr):
    """An item with its string sets sorted, so set order never decides equality."""
    if isinstance(attr, dict) and len(attr) == 1:
        (kind, inner), = attr.items()
        if kind == "SS":
            return {"SS": sorted(inner)}
        if kind == "M":
            return {"M": {k: _order_free(v) for k, v in inner.items()}}
        if kind == "L":
            return {"L": [_order_free(v) for v in inner]}
        return attr
    return {k: _order_free(v) for k, v in attr.items()}


def _within(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(10.0, min(cap_s, left - 10.0))


def _clear_bucket(s3, bucket: str) -> None:
    """Delete the objects of ``bucket`` and the bucket, backing off on a late report write."""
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


def _clear_table(ddb, table: str) -> None:
    """Delete ``table``; a bulk operation still ending keeps it in use for a while."""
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


def _read_op(ddb, arn: str) -> dict:
    return ddb.describe_bulk_operation(BulkOperationArn=arn)["BulkOperationDescription"]


def _halt(ddb, arn: str) -> None:
    """Cancel the operation if it has not ended and wait for its terminal status."""
    state = _read_op(ddb, arn)["BulkOperationStatus"]
    if state in _DONE:
        return
    if state != "CANCELLING":
        ddb.cancel_bulk_operation(BulkOperationArn=arn)
    deadline = time.monotonic() + 60
    while _read_op(ddb, arn)["BulkOperationStatus"] not in _DONE:
        if time.monotonic() > deadline:
            raise AssertionError("the bulk operation had not ended 60 s after cancelling")
        time.sleep(2)


def _ended(ddb, arn: str, budget_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        desc = _read_op(ddb, arn)
        if desc["BulkOperationStatus"] in _DONE:
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(
                f"the ION run is {desc['BulkOperationStatus']!r} after {budget_s:.0f} s"
            )
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A bulk put of Ion text writes each struct as an item: decimals become numbers, blobs
    binary, $dynamodb_SS lists string sets, structs maps and plain lists lists.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/BulkPutItems.Requesting.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/S3DataImport.Format.html
    """
    ddb = ctx.client("dynamodb")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-bpion-")
    table = ctx.unique_name("sim2real-bpion-")

    region_cfg = {}
    # CreateBucket names the Region as LocationConstraint everywhere except us-east-1.
    if ctx.region != "us-east-1":
        region_cfg["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **region_cfg)
    ctx.on_cleanup(lambda: _clear_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    text = "".join(line + "\n" for line, _ in _ION_AND_ITEMS).encode()
    s3.put_object(Bucket=bucket, Key=f"{_SOURCE}items.ion", Body=text)

    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "code", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "code", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _clear_table(ddb, table))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )

    arn = ddb.start_bulk_put_items(
        TableName=table,
        InputS3Configuration={"S3Bucket": bucket, "S3KeyPrefix": _SOURCE, "InputFormat": "ION"},
        OutputS3Configuration={"S3Bucket": bucket, "S3KeyPrefix": _REPORTS,
                               "OutputType": ["ERROR"]},
    )["BulkOperationDescription"]["BulkOperationArn"]
    ctx.on_cleanup(lambda op=arn: _halt(ddb, op))

    fin = _ended(ddb, arn, _within(ctx, _RUN_WAIT_S))
    assert fin["BulkOperationStatus"] == "COMPLETED", (
        f"the ION run ended {fin['BulkOperationStatus']!r}, failure "
        f"{fin.get('FailureCode')!r}: {fin.get('FailureMessage')!r}"
    )
    assert fin["InputS3Configuration"]["InputFormat"] == "ION", (
        f"the input format reads back as {fin['InputS3Configuration'].get('InputFormat')!r}"
    )
    assert (fin["ProcessedItemCount"], fin["FailedItemCount"]) == (len(_ION_AND_ITEMS), 0), (
        f"processed/failed {(fin['ProcessedItemCount'], fin['FailedItemCount'])!r}, "
        f"staged {len(_ION_AND_ITEMS)} structs"
    )

    for _, want in _ION_AND_ITEMS:
        key = want["code"]
        got = ddb.get_item(TableName=table, Key={"code": key}, ConsistentRead=True).get("Item")
        assert got is not None and _order_free(got) == _order_free(want), (
            f"item {key['S']!r} reads back as {got!r}, expected {want!r}"
        )
    count = ddb.scan(TableName=table, Select="COUNT", ConsistentRead=True)["Count"]
    assert count == len(_ION_AND_ITEMS), (
        f"the table holds {count} items, staged {len(_ION_AND_ITEMS)} structs"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
