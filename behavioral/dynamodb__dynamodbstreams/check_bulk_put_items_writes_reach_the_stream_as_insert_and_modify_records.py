"""bulk-put-items-writes-reach-the-stream-as-insert-and-modify-records."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bulk-put-items-writes-reach-the-stream-as-insert-and-modify-records"
GROUP = "streams"
SERVICES = ["dynamodb", "dynamodbstreams"]

_FINAL = frozenset({"COMPLETED", "COMPLETED_WITH_ERRORS", "CANCELLED", "FAILED"})


def _guarded(undo, *gone: str):
    """Teardown that runs ``undo()``; only the codes in ``gone`` count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _empty_and_delete_bucket(s3, bucket: str) -> None:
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


def _delete_table(ddb, table: str) -> None:
    _guarded(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException")()
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 150})


def _status(ddb, arn: str) -> dict:
    return ddb.describe_bulk_operation(BulkOperationArn=arn)["BulkOperationDescription"]


def _stop_operation(ddb, arn: str) -> None:
    """Cancel a still-running bulk operation and wait until it reports a final status."""
    desc = _status(ddb, arn)
    if desc["BulkOperationStatus"] in _FINAL:
        return
    try:
        ddb.cancel_bulk_operation(BulkOperationArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ValidationException":
            raise
    deadline = time.monotonic() + 240
    while _status(ddb, arn)["BulkOperationStatus"] not in _FINAL:
        if time.monotonic() > deadline:
            raise AssertionError("bulk operation did not reach a final status after cancel")
        time.sleep(2)


def _budget(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    left = 900.0 if left is None else left
    return max(10.0, min(cap_s, left - 60.0))


def _read_through(streams, stream_arn: str, marker: str, budget_s: float) -> list:
    """Every record on every shard from its start, read until the record keyed ``marker`` shows."""
    cursors: dict = {}
    records: list = []
    deadline = time.monotonic() + budget_s
    while True:
        desc = streams.describe_stream(StreamArn=stream_arn)["StreamDescription"]
        for shard in desc.get("Shards", []):
            sid = shard["ShardId"]
            if sid not in cursors:
                cursors[sid] = streams.get_shard_iterator(
                    StreamArn=stream_arn, ShardId=sid, ShardIteratorType="TRIM_HORIZON"
                )["ShardIterator"]
        for sid, cursor in list(cursors.items()):
            if cursor is None:
                continue
            page = streams.get_records(ShardIterator=cursor)
            records.extend(page.get("Records", []))
            cursors[sid] = page.get("NextShardIterator")
        if any(r["dynamodb"]["Keys"]["pk"]["S"] == marker for r in records):
            return records
        if time.monotonic() > deadline:
            seen = [r["dynamodb"]["Keys"]["pk"]["S"] for r in records]
            raise AssertionError(f"record for {marker!r} not on the stream in {budget_s}s; saw {seen!r}")
        time.sleep(1)


def _summary(record: dict) -> tuple:
    body = record["dynamodb"]
    return (record["eventName"], body["Keys"]["pk"]["S"],
            body.get("OldImage", {}).get("n", {}).get("N"),
            body.get("NewImage", {}).get("n", {}).get("N"))


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:eventing", "plane:data", "dp:api")
def run(ctx) -> None:
    """Items a bulk put writes land on the table's stream like any write: a new key as an INSERT
    with its new image, an overwritten key as a MODIFY carrying both the old and the new image.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/BulkPutItems.Considerations.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/BulkPutItems.Format.html
    """
    ddb = ctx.client("dynamodb")
    streams = ctx.client("dynamodbstreams")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-xsvc-bpstrm-")
    table = ctx.unique_name("sim2real-xsvc-bpstrm-t-")

    location = {}
    # CreateBucket takes a LocationConstraint everywhere but us-east-1.
    if ctx.region != "us-east-1":
        location["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **location)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, bucket))

    created = ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST",
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        StreamSpecification={"StreamEnabled": True, "StreamViewType": "NEW_AND_OLD_IMAGES"},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TableDescription"]
    ctx.on_cleanup(lambda: _delete_table(ddb, table))
    stream_arn = created["LatestStreamArn"]
    stream_form = (rf"arn:aws[a-z-]*:dynamodb:{re.escape(ctx.region)}:{re.escape(ctx.account)}:"
                   rf"table/{re.escape(table)}/stream/"
                   r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}")
    assert re.fullmatch(stream_form, stream_arn), (
        f"LatestStreamArn {stream_arn!r} is not this table's stream ARN with a timestamp label"
    )
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 150})

    ddb.put_item(TableName=table, Item={"pk": {"S": "existing"}, "n": {"N": "1"}})

    lines = [
        {"Item": {"pk": {"S": "alpha"}, "n": {"N": "2"}}},
        {"Item": {"pk": {"S": "beta"}, "n": {"N": "3"}}},
        {"Item": {"pk": {"S": "existing"}, "n": {"N": "7"}}},
    ]
    body = "".join(json.dumps(line, separators=(",", ":")) + "\n" for line in lines)
    s3.put_object(Bucket=bucket, Key="source/batch.json", Body=body.encode())

    arn = ddb.start_bulk_put_items(
        ClientToken=str(uuid.uuid4()),
        TableName=table,
        InputS3Configuration={"S3Bucket": bucket, "S3KeyPrefix": "source/",
                              "InputFormat": "DYNAMODB_JSON"},
        OutputS3Configuration={"S3Bucket": bucket, "S3KeyPrefix": "report",
                               "OutputType": ["ERROR"]},
    )["BulkOperationDescription"]["BulkOperationArn"]
    ctx.on_cleanup(lambda: _stop_operation(ddb, arn))
    bulk_form = (rf"arn:aws[a-z-]*:dynamodb:{re.escape(ctx.region)}:{re.escape(ctx.account)}:"
                 r"bulk-operation/[0-9A-Za-z-]+")
    assert re.fullmatch(bulk_form, arn), f"BulkOperationArn {arn!r} is not a bulk-operation ARN"

    deadline = time.monotonic() + _budget(ctx, 1500.0)
    desc = _status(ddb, arn)
    while desc["BulkOperationStatus"] not in _FINAL:
        if time.monotonic() > deadline:
            raise AssertionError(f"bulk operation still {desc['BulkOperationStatus']!r}")
        time.sleep(2)
        desc = _status(ddb, arn)
    outcome = (desc["BulkOperationStatus"], desc.get("FailedItemCount"))
    assert outcome == ("COMPLETED", 0), (
        f"(status, failed items) was {outcome!r}, failure code {desc.get('FailureCode')!r}; "
        "expected ('COMPLETED', 0)"
    )

    # A write after the bulk run completed bounds the read: its record follows every bulk record.
    ddb.put_item(TableName=table, Item={"pk": {"S": "after"}, "n": {"N": "0"}})
    records = _read_through(streams, stream_arn, "after", _budget(ctx, 120.0))

    got = sorted(_summary(r) for r in records)
    want = sorted([
        ("INSERT", "existing", None, "1"),
        ("INSERT", "alpha", None, "2"),
        ("INSERT", "beta", None, "3"),
        ("MODIFY", "existing", "1", "7"),
        ("INSERT", "after", None, "0"),
    ])
    assert got == want, f"stream records (event, key, old n, new n) were {got!r}, expected {want!r}"

    sources = {(r["eventSource"], r["dynamodb"]["StreamViewType"]) for r in records}
    assert sources == {("aws:dynamodb", "NEW_AND_OLD_IMAGES")}, (
        f"(eventSource, StreamViewType) across the records was {sorted(sources)!r}"
    )

    stored = ddb.get_item(TableName=table, Key={"pk": {"S": "existing"}},
                          ConsistentRead=True).get("Item")
    assert stored == {"pk": {"S": "existing"}, "n": {"N": "7"}}, (
        f"the overwritten item reads back as {stored!r}, expected n=7"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
