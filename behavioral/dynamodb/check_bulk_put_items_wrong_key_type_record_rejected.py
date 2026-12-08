"""bulk-put-items-wrong-key-type-record-rejected."""
from __future__ import annotations

import gzip
import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bulk-put-items-wrong-key-type-record-rejected"
GROUP = "bulk-operations"
SERVICES = ["dynamodb"]

_COMPLETE_WAIT_S = 1500.0
_IN = "records/"
_OUT = "errors/"
_TERMINAL = {"COMPLETED", "COMPLETED_WITH_ERRORS", "CANCELLED", "FAILED"}
_ARN = re.compile(r"arn:(aws[a-z-]*):dynamodb:([a-z0-9-]+):(\d{12}):bulk-operation/([A-Za-z0-9-]+)")
# DynamoDB refuses a key attribute whose type differs from the key schema with this text.
_MISMATCH = "One or more parameter values were invalid: Type mismatch for key {key} expected: {want} actual: {got}"

_GOOD = [
    {"pk": {"S": "kept-1"}, "size": {"N": "10"}},
    {"pk": {"S": "kept-2"}, "size": {"N": "20"}},
]
# The table's partition key is a string; this record carries it as a number.
_BAD = {"pk": {"N": "404"}, "size": {"N": "30"}}


def _budget_s(ctx, cap_s: float) -> float:
    """A wait's bound: ``cap_s`` within the runner's remaining time, with a 10 s floor."""
    left = ctx.time_left()
    return cap_s if left is None else max(10.0, min(cap_s, left - 10.0))


def _clear_bucket(s3, bucket: str, budget_s: float = 90.0) -> None:
    """Delete all objects and then ``bucket``, listing again when a late report arrives."""
    deadline = time.monotonic() + budget_s
    while True:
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
            if code != "BucketNotEmpty" or time.monotonic() > deadline:
                raise
            time.sleep(2)


def _remove_table(ddb, table: str, budget_s: float = 90.0) -> None:
    """Delete ``table``, backing off while a bulk operation that is ending still holds it."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        try:
            ddb.delete_table(TableName=table)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ResourceInUseException" or time.monotonic() > deadline:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 8.0)


def _finish(ddb, arn: str, budget_s: float = 60.0) -> None:
    """Cancel ``arn`` unless it has ended, and wait for a terminal status."""
    status = ddb.describe_bulk_operation(BulkOperationArn=arn)[
        "BulkOperationDescription"]["BulkOperationStatus"]
    if status in _TERMINAL:
        return
    if status != "CANCELLING":
        ddb.cancel_bulk_operation(BulkOperationArn=arn)
    deadline = time.monotonic() + budget_s
    while time.monotonic() < deadline:
        status = ddb.describe_bulk_operation(BulkOperationArn=arn)[
            "BulkOperationDescription"]["BulkOperationStatus"]
        if status in _TERMINAL:
            return
        time.sleep(2)
    raise AssertionError(f"bulk operation still {status!r} after {budget_s}s of cleanup")


def _poll_terminal(ddb, arn: str, budget_s: float) -> dict:
    """Read DescribeBulkOperation until a terminal status, then return the description."""
    deadline = time.monotonic() + budget_s
    while True:
        desc = ddb.describe_bulk_operation(BulkOperationArn=arn)["BulkOperationDescription"]
        if desc["BulkOperationStatus"] in _TERMINAL:
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(
                f"bulk operation still {desc['BulkOperationStatus']!r} after {budget_s:.0f}s"
            )
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A bulk put record whose partition key has the wrong type is refused alone: the run ends
    COMPLETED_WITH_ERRORS with one failed item, that key is never written and its neighbours are,
    and the error report names the record's position and the key type mismatch.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/BulkPutItems.Requesting.html
    """
    ddb = ctx.client("dynamodb")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-bulkbad-")
    table = ctx.unique_name("sim2real-bulkbad-")

    where = {}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        where["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(lambda: _clear_bucket(s3, bucket))
    lines = [_GOOD[0], _BAD, _GOOD[1]]
    s3.put_object(Bucket=bucket, Key=f"{_IN}batch.json",
                  Body="".join(json.dumps({"Item": i}) + "\n" for i in lines).encode())

    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _remove_table(ddb, table))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )

    started = ddb.start_bulk_put_items(
        ClientToken=str(uuid.uuid4()),
        TableName=table,
        InputS3Configuration={
            "S3Bucket": bucket, "S3KeyPrefix": _IN,
            "InputFormat": "DYNAMODB_JSON", "InputCompressionType": "NONE",
        },
        OutputS3Configuration={"S3Bucket": bucket, "S3KeyPrefix": _OUT, "OutputType": ["ERROR"]},
        PerformanceTier="STANDARD",
    )["BulkOperationDescription"]
    arn = started["BulkOperationArn"]
    ctx.on_cleanup(lambda op=arn: _finish(ddb, op))
    shape = _ARN.fullmatch(arn)
    assert shape and shape.group(2, 3) == (ctx.region, ctx.account), (
        "the start returned a handle that is not a bulk-operation ARN of this account and Region"
    )
    partition = shape.group(1)

    done = _poll_terminal(ddb, arn, _budget_s(ctx, _COMPLETE_WAIT_S))
    assert done["BulkOperationStatus"] == "COMPLETED_WITH_ERRORS", (
        f"the run ended {done['BulkOperationStatus']!r} with "
        f"{done.get('FailureCode')!r}: {done.get('FailureMessage')!r}"
    )
    counts = (done["ProcessedItemCount"], done["FailedItemCount"])
    assert counts == (len(lines), 1), f"processed and failed counts {counts!r}, staged 3 with 1 bad"

    for item in _GOOD:
        got = ddb.get_item(TableName=table, Key={"pk": item["pk"]}, ConsistentRead=True).get("Item")
        assert got == item, f"the valid record {item['pk']!r} reads back as {got!r}"
    stored = sorted(i["pk"]["S"] for i in ddb.scan(TableName=table, ConsistentRead=True)["Items"])
    assert stored == ["kept-1", "kept-2"], f"the table holds keys {stored!r}"

    keys = [o["Key"] for page in s3.get_paginator("list_objects_v2").paginate(
        Bucket=bucket, Prefix=_OUT) for o in page.get("Contents", [])]
    manifests = [k for k in keys if k.endswith("/manifest-files.json")]
    assert len(manifests) == 1, f"{len(manifests)} completion manifests among {len(keys)} report objects"
    errors = [k for k in keys if k not in manifests]
    assert len(errors) == 1, f"{len(errors)} error reports beside the manifest, expected 1"
    raw = s3.get_object(Bucket=bucket, Key=errors[0])["Body"].read()
    if raw[:2] == b"\x1f\x8b":
        raw = gzip.decompress(raw)
    failures = [json.loads(line) for line in raw.decode().splitlines() if line.strip()]
    source_arn = f"arn:{partition}:s3:::{bucket}/{_IN}batch.json"
    got = [(f["itemLocation"], f["errorMessages"]) for f in failures]
    want = [({"inputSourceArn": source_arn, "itemIndex": lines.index(_BAD)},
             [_MISMATCH.format(key="pk", want="S", got="N")])]
    assert got == want, f"the error report records {got!r}, expected {want!r}"
    body = s3.get_object(Bucket=bucket, Key=manifests[0])["Body"].read().decode()
    entries = [json.loads(line) for line in body.splitlines() if line.strip()]
    seen = [(e["inputSourceArn"], e["fileProcessingStatus"], e["processedRanges"]) for e in entries]
    want = [(source_arn, "FULLY_PROCESSED", [[0, len(lines) - 1]])]
    assert seen == want, f"the manifest records {seen!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
