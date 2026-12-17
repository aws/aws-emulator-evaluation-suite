"""bulk-put-items-gzip-input-round-trips-every-attribute-type."""
from __future__ import annotations

import base64
import gzip
import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bulk-put-items-gzip-input-round-trips-every-attribute-type"
GROUP = "bulk-operations"
SERVICES = ["dynamodb"]

_LOAD_WAIT_S = 900.0
_PREFIX = "gz-in/"
_REPORTS = "gz-out/"
_FINAL = frozenset({"COMPLETED", "COMPLETED_WITH_ERRORS", "CANCELLED", "FAILED"})
_BLOB = b"\x00\x01binary\xff"


def _typed_items() -> list[dict]:
    """Items as the client reads them back; together they use every DynamoDB attribute type."""
    return [
        {"pk": {"S": "scalars"}, "n": {"N": "-12.5"}, "b": {"B": _BLOB},
         "flag": {"BOOL": True}, "nothing": {"NULL": True}},
        {"pk": {"S": "sets"}, "ss": {"SS": ["a", "b"]}, "ns": {"NS": ["1", "2"]},
         "bs": {"BS": [b"x", b"y"]}},
        {"pk": {"S": "documents"},
         "l": {"L": [{"S": "one"}, {"N": "2"}, {"BOOL": False}]},
         "m": {"M": {"inner": {"M": {"deep": {"S": "v"}}}, "count": {"N": "7"}}}},
    ]


def _as_json(value):
    """The DynamoDB JSON form of a client-side attribute map: binary values as base64 text."""
    if isinstance(value, bytes):
        return base64.b64encode(value).decode()
    if isinstance(value, dict):
        return {k: _as_json(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_as_json(v) for v in value]
    return value


def _left(ctx, cap_s: float) -> float:
    """A wait bound of ``cap_s`` that never outlasts the runner's remaining time (10 s floor)."""
    remaining = ctx.time_left()
    return cap_s if remaining is None else max(10.0, min(cap_s, remaining - 10.0))


def _sort_sets(item: dict) -> dict:
    """``item`` with set members sorted, since a set's order is not part of its value."""
    out = {}
    for name, attr in item.items():
        (kind, val), = attr.items()
        out[name] = {kind: sorted(val)} if kind in ("SS", "NS", "BS") else attr
    return out


def _purge_bucket(s3, bucket: str) -> None:
    """Empty and delete ``bucket``, retrying with backoff while late report objects appear."""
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


def _purge_table(ddb, table: str) -> None:
    """Delete ``table``, waiting out the brief hold an ending bulk operation keeps on it."""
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


def _status(ddb, arn: str) -> dict:
    return ddb.describe_bulk_operation(BulkOperationArn=arn)["BulkOperationDescription"]


def _halt(ddb, arn: str) -> None:
    """Cancel a still-running operation and wait for it to settle."""
    if _status(ddb, arn)["BulkOperationStatus"] == "IN_PROGRESS":
        ddb.cancel_bulk_operation(BulkOperationArn=arn)
    for _ in range(40):
        state = _status(ddb, arn)["BulkOperationStatus"]
        if state in _FINAL:
            return
        time.sleep(2)
    raise AssertionError(f"bulk operation still {state!r} after cancelling it")


def _until_final(ddb, arn: str, budget_s: float) -> dict:
    """Poll the operation to a final status and return that description."""
    stop = time.monotonic() + budget_s
    while True:
        desc = _status(ddb, arn)
        if desc["BulkOperationStatus"] in _FINAL:
            return desc
        if time.monotonic() > stop:
            raise AssertionError(f"still {desc['BulkOperationStatus']!r} after {budget_s:.0f} s")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A bulk put reading a GZIP-compressed DynamoDB JSON object writes every record with each
    attribute type intact, counts the object's compressed size as its input bytes, and its manifest
    names the object by its own ETag as fully processed.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/BulkPutItems.Format.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/BulkPutItems.Output.html
    """
    ddb = ctx.client("dynamodb")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-bulkgz-")
    table = ctx.unique_name("sim2real-bulkgz-")
    items = _typed_items()

    location = {}
    if ctx.region != "us-east-1":
        location["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **location)
    ctx.on_cleanup(lambda: _purge_bucket(s3, bucket))
    key = f"{_PREFIX}items.json.gz"
    text = "".join(json.dumps({"Item": _as_json(i)}) + "\n" for i in items)
    s3.put_object(Bucket=bucket, Key=key, Body=gzip.compress(text.encode(), mtime=0))
    head = s3.head_object(Bucket=bucket, Key=key)

    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _purge_table(ddb, table))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 120})

    arn = ddb.start_bulk_put_items(
        ClientToken=str(uuid.uuid4()),
        TableName=table,
        InputS3Configuration={
            "S3Bucket": bucket, "S3KeyPrefix": _PREFIX,
            "InputFormat": "DYNAMODB_JSON", "InputCompressionType": "GZIP",
        },
        OutputS3Configuration={"S3Bucket": bucket, "S3KeyPrefix": _REPORTS, "OutputType": ["ERROR"]},
    )["BulkOperationDescription"]["BulkOperationArn"]
    ctx.on_cleanup(lambda op=arn: _halt(ddb, op))

    final = _until_final(ddb, arn, _left(ctx, _LOAD_WAIT_S))
    summary = (final["BulkOperationStatus"], final.get("ProcessedItemCount"), final.get("FailedItemCount"))
    assert summary == ("COMPLETED", len(items), 0), (
        f"status, processed and failed counts {summary!r} "
        f"({final.get('FailureCode')!r}: {final.get('FailureMessage')!r})"
    )
    sizes = (final.get("TotalInputBytes"), final.get("ProcessedInputBytes"))
    assert sizes == (head["ContentLength"], head["ContentLength"]), (
        f"total and processed input bytes {sizes!r}; the compressed object is {head['ContentLength']} bytes"
    )

    for want in items:
        got = ddb.get_item(TableName=table, Key={"pk": want["pk"]}, ConsistentRead=True).get("Item")
        assert got is not None, f"record {want['pk']['S']!r} was never written"
        assert _sort_sets(got) == _sort_sets(want), f"record {want['pk']['S']!r} reads back as {got!r}"

    keys = [
        o["Key"]
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=_REPORTS)
        for o in page.get("Contents", [])
    ]
    manifests = [k for k in keys if k.endswith("/manifest-files.json")]
    assert len(manifests) == 1, f"report objects {keys!r} hold {len(manifests)} manifests"
    assert [k for k in keys if "/errors/" in k] == [], f"an error report exists among {keys!r}"
    body = s3.get_object(Bucket=bucket, Key=manifests[0])["Body"].read().decode()
    lines = [json.loads(line) for line in body.splitlines() if line.strip()]
    seen = [(e["inputSourceArn"], e["fileProcessingStatus"], e["processedRanges"], e["etag"])
            for e in lines]
    partition = arn.split(":")[1]
    want = [(f"arn:{partition}:s3:::{bucket}/{key}", "FULLY_PROCESSED", [[0, len(items) - 1]], head["ETag"].strip('"'))]
    assert seen == want, f"the manifest lists {seen!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
