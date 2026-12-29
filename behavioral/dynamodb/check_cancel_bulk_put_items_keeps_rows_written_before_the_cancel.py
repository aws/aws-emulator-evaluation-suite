"""cancel-bulk-put-items-keeps-rows-written-before-the-cancel."""
from __future__ import annotations

import gzip
import io
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cancel-bulk-put-items-keeps-rows-written-before-the-cancel"
GROUP = "bulk-operations"
SERVICES = ["dynamodb"]

_STAGE = "load/"
_OUT = "out/"
_OBJECTS = 30
_PER_OBJECT = 100
_TOTAL = _OBJECTS * _PER_OBJECT
# Each record carries 60 KB of padding, so the load is still IN_PROGRESS when the cancel is sent;
# a cancel need not stop the writes early, so the check grades only that the stored rows
# match the manifest's processed records.
_PAD = 60_000
_RATE = 1024
_INDEX = "by-tag"
_TERMINAL = {"COMPLETED", "COMPLETED_WITH_ERRORS", "CANCELLED", "FAILED"}


def _undo(fn, *absent: str):
    """Wrap a delete so it raises on anything but the resource's own not-found codes."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent:
                raise

    return call


def _empty_and_drop(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _drop_table(ddb, table: str) -> None:
    ddb.delete_table(TableName=table)
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 120}
    )


def _describe(ddb, arn: str) -> dict:
    return ddb.describe_bulk_operation(BulkOperationArn=arn)["BulkOperationDescription"]


def _left(ctx) -> float:
    left = ctx.time_left()
    return 900.0 if left is None else left


def _wait_terminal(ctx, ddb, arn: str) -> dict:
    """Read the operation until its status is terminal, bounded by the time the check has left."""
    budget_s = max(30.0, min(600.0, _left(ctx) - 120.0))
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        desc = _describe(ddb, arn)
        if desc["BulkOperationStatus"] in _TERMINAL:
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(
                f"operation still {desc['BulkOperationStatus']!r} after {budget_s:.0f}s"
            )
        time.sleep(pause)
        pause = min(pause * 1.5, 8.0)


def _stop_if_running(ctx, ddb, arn: str) -> None:
    """Cancel the operation if it is still writing, then wait for it to settle."""
    if _describe(ddb, arn)["BulkOperationStatus"] == "IN_PROGRESS":
        ddb.cancel_bulk_operation(BulkOperationArn=arn)
    _wait_terminal(ctx, ddb, arn)


def _first_progress(ctx, ddb, arn: str) -> dict:
    """The first description that reports processed records while the operation is still running."""
    budget_s = max(30.0, min(300.0, _left(ctx) - 300.0))
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        desc = _describe(ddb, arn)
        status = desc["BulkOperationStatus"]
        assert status == "IN_PROGRESS", (
            f"the load reached {status!r} before any progress was reported; "
            f"processed {desc.get('ProcessedItemCount')!r} of {_TOTAL}"
        )
        if desc.get("ProcessedItemCount", 0) > 0:
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"no processed records reported within {budget_s:.0f}s")
        time.sleep(pause)
        pause = min(pause * 1.5, 6.0)


def _row_key(obj: int, n: int) -> str:
    return f"o{obj:02d}-r{n:03d}"


def _object_body(obj: int) -> bytes:
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb") as gz:
        for n in range(_PER_OBJECT):
            item = {"pk": {"S": _row_key(obj, n)}, "tag": {"S": "t"}, "pad": {"S": "z" * _PAD}}
            gz.write((json.dumps({"Item": item}) + "\n").encode())
    return buf.getvalue()


def _index_keys(ddb, table: str) -> set:
    keys = set()
    for page in ddb.get_paginator("scan").paginate(TableName=table, IndexName=_INDEX):
        keys.update(i["pk"]["S"] for i in page["Items"])
    return keys


def _converge_index(ctx, ddb, table: str, want: set) -> set:
    """Poll the keys-only index until it holds exactly ``want``; an index may trail the table."""
    budget_s = max(30.0, min(180.0, _left(ctx) - 120.0))
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        got = _index_keys(ddb, table)
        if got == want or time.monotonic() > deadline:
            return got
        time.sleep(pause)
        pause = min(pause * 1.5, 8.0)


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A cancel sent while a bulk put is IN_PROGRESS rolls nothing back: the load settles CANCELLED,
    and exactly the records its completion manifest lists as processed, at least those counted
    before the cancel and possibly every record staged, are stored and readable.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/BulkPutItems.Considerations.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/BulkPutItems.Requesting.html
    """
    ddb = ctx.client("dynamodb")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-bpkeep-").lower()
    table = ctx.unique_name("sim2real-bpkeep-")

    extra = {}
    if ctx.region != "us-east-1":
        extra["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **extra)
    ctx.on_cleanup(_undo(lambda: _empty_and_drop(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    for obj in range(_OBJECTS):
        s3.put_object(Bucket=bucket, Key=f"{_STAGE}part-{obj:02d}.json.gz", Body=_object_body(obj))

    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[
            {"AttributeName": "pk", "AttributeType": "S"},
            {"AttributeName": "tag", "AttributeType": "S"},
        ],
        GlobalSecondaryIndexes=[{
            "IndexName": _INDEX,
            "KeySchema": [{"AttributeName": "tag", "KeyType": "HASH"},
                          {"AttributeName": "pk", "KeyType": "RANGE"}],
            "Projection": {"ProjectionType": "KEYS_ONLY"},
        }],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_undo(lambda: _drop_table(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    arn = ddb.start_bulk_put_items(
        TableName=table,
        InputS3Configuration={
            "S3Bucket": bucket, "S3KeyPrefix": _STAGE,
            "InputFormat": "DYNAMODB_JSON", "InputCompressionType": "GZIP",
        },
        OutputS3Configuration={"S3Bucket": bucket, "S3KeyPrefix": _OUT, "OutputType": ["ERROR"]},
        MaxWriteRequestUnits=_RATE,
    )["BulkOperationDescription"]["BulkOperationArn"]
    # The table stays in use until the operation settles, so this runs before the table's delete.
    ctx.on_cleanup(lambda a=arn: _stop_if_running(ctx, ddb, a))
    assert re.fullmatch(
        rf"arn:[a-z-]+:dynamodb:{re.escape(ctx.region)}:{ctx.account}:bulk-operation/[0-9]+-[0-9a-f]+",
        arn,
    ), f"the start returned an operation ARN of unexpected shape ({len(arn)} chars)"

    before = _first_progress(ctx, ddb, arn)["ProcessedItemCount"]
    answer = ddb.cancel_bulk_operation(BulkOperationArn=arn)
    assert answer["BulkOperationStatus"] == "CANCELLING", (
        f"the cancel of a running load answered {answer['BulkOperationStatus']!r}"
    )

    final = _wait_terminal(ctx, ddb, arn)
    assert (final["BulkOperationStatus"], final.get("FailureCode")) == ("CANCELLED", "RequestCancelled"), (
        f"the cancelled load settled as {final['BulkOperationStatus']!r} "
        f"with failure code {final.get('FailureCode')!r}"
    )
    assert final["FailedItemCount"] == 0, f"{final['FailedItemCount']!r} valid records failed"
    processed = final["ProcessedItemCount"]
    assert before <= processed <= _TOTAL, (
        f"processed {processed!r} after the cancel, {before!r} before it, of {_TOTAL} staged"
    )

    partition = arn.split(":")[1]
    origin = {
        f"arn:{partition}:s3:::{bucket}/{_STAGE}part-{obj:02d}.json.gz": obj for obj in range(_OBJECTS)
    }
    listed = [
        o["Key"]
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=_OUT)
        for o in page.get("Contents", [])
    ]
    manifests = [k for k in listed if k.endswith("/manifest-files.json")]
    assert len(manifests) == 1, f"{len(manifests)} completion manifests among {len(listed)} outputs"
    text = s3.get_object(Bucket=bucket, Key=manifests[0])["Body"].read().decode()
    entries = [json.loads(line) for line in text.splitlines() if line.strip()]
    strangers = [e["inputSourceArn"] for e in entries if e["inputSourceArn"] not in origin]
    assert not strangers, f"the manifest names objects that were never staged: {strangers!r}"
    done = {
        _row_key(origin[e["inputSourceArn"]], n)
        for e in entries
        for lo, hi in e.get("processedRanges", [])
        for n in range(lo, hi + 1)
    }
    assert len(done) == processed, (
        f"the manifest's ranges cover {len(done)} records, the operation reports {processed}"
    )

    stored = _converge_index(ctx, ddb, table, done)
    assert stored == done, (
        f"{len(stored)} rows stored after the cancel; {len(done - stored)} processed records "
        f"missing, {len(stored - done)} unprocessed records present"
    )
    for key in (min(done), max(done)):
        got = ddb.get_item(TableName=table, Key={"pk": {"S": key}}, ConsistentRead=True).get("Item")
        want = {"pk": {"S": key}, "tag": {"S": "t"}, "pad": {"S": "z" * _PAD}}
        assert got == want, (
            f"row {key!r} read back with attributes {sorted(got or {})!r} "
            f"and pad length {len((got or {}).get('pad', {}).get('S', ''))}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
