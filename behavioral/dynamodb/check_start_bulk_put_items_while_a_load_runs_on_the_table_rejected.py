"""start-bulk-put-items-while-a-load-runs-on-the-table-rejected."""
from __future__ import annotations

import gzip
import io
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-bulk-put-items-while-a-load-runs-on-the-table-rejected"
GROUP = "bulk-operations"
SERVICES = ["dynamodb"]

_LONG = "long/"
_SHORT = "short/"
_OUT = "out/"
_OBJECTS = 20
_PER_OBJECT = 100
# 60 KB records at the minimum write rate keep the first load writing for minutes.
_PAD = 60_000
_RATE = 1024
_SHORT_KEYS = ("late-a", "late-b")
_TERMINAL = {"COMPLETED", "COMPLETED_WITH_ERRORS", "CANCELLED", "FAILED"}


def _guard(fn, *gone: str):
    """A teardown that re-raises every failure except the resource's own not-found codes."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _purge_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _purge_table(ddb, table: str) -> None:
    ddb.delete_table(TableName=table)
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 120}
    )


def _status(ddb, arn: str) -> dict:
    return ddb.describe_bulk_operation(BulkOperationArn=arn)["BulkOperationDescription"]


def _remaining(ctx) -> float:
    left = ctx.time_left()
    return 900.0 if left is None else left


def _settle(ctx, ddb, arn: str) -> dict:
    """The operation's description once its status is terminal, within the check's time."""
    budget_s = max(30.0, min(600.0, _remaining(ctx) - 120.0))
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        desc = _status(ddb, arn)
        if desc["BulkOperationStatus"] in _TERMINAL:
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(
                f"operation still {desc['BulkOperationStatus']!r} after {budget_s:.0f}s"
            )
        time.sleep(pause)
        pause = min(pause * 1.5, 8.0)


def _halt(ctx, ddb, arn: str) -> None:
    """Cancel a still-running operation and wait until it settles."""
    if _status(ddb, arn)["BulkOperationStatus"] == "IN_PROGRESS":
        ddb.cancel_bulk_operation(BulkOperationArn=arn)
    _settle(ctx, ddb, arn)


def _writing(ctx, ddb, arn: str) -> dict:
    """Poll until the operation reports processed records while still IN_PROGRESS."""
    budget_s = max(30.0, min(300.0, _remaining(ctx) - 400.0))
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        desc = _status(ddb, arn)
        assert desc["BulkOperationStatus"] == "IN_PROGRESS", (
            f"the first load reached {desc['BulkOperationStatus']!r} before it reported progress"
        )
        if desc.get("ProcessedItemCount", 0) > 0:
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"the first load reported no progress within {budget_s:.0f}s")
        time.sleep(pause)
        pause = min(pause * 1.5, 6.0)


def _gz_lines(items: list) -> bytes:
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb") as gz:
        for item in items:
            gz.write((json.dumps({"Item": item}) + "\n").encode())
    return buf.getvalue()


def _refused(fn) -> tuple:
    """``(code, message)`` of the refusal ``fn`` meets; a call that succeeds raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the start was accepted while a load ran: {result!r}")


def _present(ddb, table: str) -> list:
    return [
        k for k in _SHORT_KEYS
        if "Item" in ddb.get_item(TableName=table, Key={"pk": {"S": k}}, ConsistentRead=True)
    ]


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A table takes one bulk put at a time: a second start while a load is writing is refused
    with ResourceInUseException and writes nothing, and the same start succeeds once it settles.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/BulkPutItems.Requesting.html
    """
    ddb = ctx.client("dynamodb")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-bpbusy-").lower()
    table = ctx.unique_name("sim2real-bpbusy-")

    extra = {}
    if ctx.region != "us-east-1":
        extra["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **extra)
    ctx.on_cleanup(_guard(lambda: _purge_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    for obj in range(_OBJECTS):
        rows = [{"pk": {"S": f"bulk-{obj:02d}-{n:03d}"}, "pad": {"S": "q" * _PAD}}
                for n in range(_PER_OBJECT)]
        s3.put_object(Bucket=bucket, Key=f"{_LONG}chunk-{obj:02d}.json.gz", Body=_gz_lines(rows))
    s3.put_object(
        Bucket=bucket, Key=f"{_SHORT}late.json.gz",
        Body=_gz_lines([{"pk": {"S": k}, "pad": {"S": "small"}} for k in _SHORT_KEYS]),
    )

    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_guard(lambda: _purge_table(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    def start(prefix: str) -> dict:
        return ddb.start_bulk_put_items(
            TableName=table,
            InputS3Configuration={
                "S3Bucket": bucket, "S3KeyPrefix": prefix,
                "InputFormat": "DYNAMODB_JSON", "InputCompressionType": "GZIP",
            },
            OutputS3Configuration={
                "S3Bucket": bucket, "S3KeyPrefix": _OUT, "OutputType": ["ERROR"],
            },
            MaxWriteRequestUnits=_RATE,
        )["BulkOperationDescription"]

    arn_shape = rf"arn:[a-z-]+:dynamodb:{re.escape(ctx.region)}:{ctx.account}:bulk-operation/[0-9]+-[0-9a-f]+"
    first = start(_LONG)["BulkOperationArn"]
    ctx.on_cleanup(lambda a=first: _halt(ctx, ddb, a))
    assert re.fullmatch(arn_shape, first), f"the first start returned a {len(first)}-char ARN"
    _writing(ctx, ddb, first)

    code, message = _refused(lambda: start(_SHORT))
    assert (code, message) == ("ResourceInUseException", "Table has ongoing bulk operations, please wait and try again"), (
        f"a second start during a running load answered {code!r}: {message!r}"
    )

    settled = _settle(ctx, ddb, first)
    assert settled["BulkOperationStatus"] == "COMPLETED", (
        f"the first load settled as {settled['BulkOperationStatus']!r}"
    )
    assert _present(ddb, table) == [], "the refused start's records reached the table"

    second = start(_SHORT)
    ctx.on_cleanup(lambda a=second["BulkOperationArn"]: _halt(ctx, ddb, a))
    assert re.fullmatch(arn_shape, second["BulkOperationArn"]), (
        f"the repeated start returned a {len(second['BulkOperationArn'])}-char ARN"
    )
    assert second["BulkOperationArn"] != first, "the repeated start answered the first load's ARN"
    done = _settle(ctx, ddb, second["BulkOperationArn"])
    assert (done["BulkOperationStatus"], done["ProcessedItemCount"]) == ("COMPLETED", 2), (
        f"the repeated start settled as {done['BulkOperationStatus']!r} "
        f"after {done['ProcessedItemCount']!r} records"
    )
    landed = _present(ddb, table)
    assert landed == list(_SHORT_KEYS), (
        f"after the repeated start the table holds {landed!r} of {list(_SHORT_KEYS)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
