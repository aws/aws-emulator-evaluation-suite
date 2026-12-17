"""bulk-put-items-unknown-record-field-stops-its-object-rejected."""
from __future__ import annotations

import gzip
import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bulk-put-items-unknown-record-field-stops-its-object-rejected"
GROUP = "bulk-operations"
SERVICES = ["dynamodb"]

_RUN_WAIT_S = 900.0
_INPUT = "objects/"
_OUTPUT = "outcome/"
_TERMINAL = ("COMPLETED", "COMPLETED_WITH_ERRORS", "CANCELLED", "FAILED")

# A record may carry only Item and the three condition fields; the middle one adds a fourth.
_BROKEN = [
    {"Item": {"pk": {"S": "before"}}},
    {"Item": {"pk": {"S": "offender"}}, "Note": "not a record field"},
    {"Item": {"pk": {"S": "after"}}},
]
# The report row for such a record carries no item index: the read of the object ends there.
_STOP_MESSAGE = (
    "Unexpected top-level field. Expected one of [Item, ConditionExpression, "
    "ExpressionAttributeNames, ExpressionAttributeValues]. Remainder of the file will not be processed."
)
_CLEAN = [
    {"Item": {"pk": {"S": "other-1"}}},
    {"Item": {"pk": {"S": "other-2"}}},
]


def _limit(ctx, cap_s: float) -> float:
    """``cap_s`` held under the runner's remaining time for the check, at least 10 s."""
    remaining = ctx.time_left()
    return cap_s if remaining is None else max(10.0, min(cap_s, remaining - 10.0))


def _lines(records: list[dict]) -> bytes:
    return "".join(json.dumps(r) + "\n" for r in records).encode()


def _wipe_bucket(s3, bucket: str) -> None:
    """Delete the bucket after its objects, retrying with backoff while late reports land."""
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


def _wipe_table(ddb, table: str) -> None:
    """Delete the table, backing off while an operation that is ending still holds it."""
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


def _end_op(ddb, arn: str) -> None:
    """Cancel an operation that still runs and wait for its terminal status."""
    if _read_op(ddb, arn)["BulkOperationStatus"] == "IN_PROGRESS":
        ddb.cancel_bulk_operation(BulkOperationArn=arn)
    for _ in range(40):
        status = _read_op(ddb, arn)["BulkOperationStatus"]
        if status in _TERMINAL:
            return
        time.sleep(2)
    raise AssertionError(f"bulk operation still {status!r} after cancelling it")


@tags("axis:rejection", "cap:c2", "cap:c4", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A bulk put record with a top-level field outside Item and its condition fields stops the
    read of its own object: records before it are written, records after it are not, another
    object loads in full, and the error report and manifest locate the stop.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/BulkPutItems.Format.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/BulkPutItems.Output.html
    """
    ddb = ctx.client("dynamodb")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-bulkstop-")
    table = ctx.unique_name("sim2real-bulkstop-")

    spot = {}
    if ctx.region != "us-east-1":
        spot["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **spot)
    ctx.on_cleanup(lambda: _wipe_bucket(s3, bucket))
    broken_key, clean_key = f"{_INPUT}broken.json", f"{_INPUT}clean.json"
    s3.put_object(Bucket=bucket, Key=broken_key, Body=_lines(_BROKEN))
    s3.put_object(Bucket=bucket, Key=clean_key, Body=_lines(_CLEAN))

    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _wipe_table(ddb, table))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 120})

    arn = ddb.start_bulk_put_items(
        ClientToken=str(uuid.uuid4()),
        TableName=table,
        InputS3Configuration={"S3Bucket": bucket, "S3KeyPrefix": _INPUT, "InputFormat": "DYNAMODB_JSON"},
        OutputS3Configuration={"S3Bucket": bucket, "S3KeyPrefix": _OUTPUT, "OutputType": ["ERROR"]},
    )["BulkOperationDescription"]["BulkOperationArn"]
    ctx.on_cleanup(lambda op=arn: _end_op(ddb, op))

    deadline = time.monotonic() + _limit(ctx, _RUN_WAIT_S)
    while (desc := _read_op(ddb, arn))["BulkOperationStatus"] not in _TERMINAL:
        assert time.monotonic() < deadline, f"bulk operation still {desc['BulkOperationStatus']!r}"
        time.sleep(2)
    ending = (desc["BulkOperationStatus"], desc.get("FailedItemCount"), desc.get("FailureCode"))
    assert ending == ("COMPLETED_WITH_ERRORS", 1, None), (
        f"status, failed count and failure code {ending!r} ({desc.get('FailureMessage')!r})"
    )
    size = len(_lines(_BROKEN)) + len(_lines(_CLEAN))
    read = (desc.get("ProcessedInputBytes"), desc.get("TotalInputBytes"))
    assert read == (size, size), f"processed and total input bytes {read!r}; the objects hold {size}"

    stored = sorted(i["pk"]["S"] for i in ddb.scan(TableName=table, ConsistentRead=True)["Items"])
    assert stored == ["before", "other-1", "other-2"], f"the table holds keys {stored!r}"

    partition = arn.split(":")[1]
    keys = [
        o["Key"]
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=_OUTPUT)
        for o in page.get("Contents", [])
    ]
    manifests = [k for k in keys if k.endswith("/manifest-files.json")]
    assert len(manifests) == 1, f"report objects {keys!r} hold {len(manifests)} manifests"
    rows = []
    for key in (k for k in keys if "/errors/" in k):
        raw = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
        rows.extend(json.loads(x) for x in gzip.decompress(raw).decode().splitlines() if x)
    located = [(r["itemLocation"], r["errorMessages"]) for r in rows]
    want_row = (
        {"inputSourceArn": f"arn:{partition}:s3:::{bucket}/{broken_key}"},
        [_STOP_MESSAGE],
    )
    assert located == [want_row], f"the error report holds {located!r}"
    body = s3.get_object(Bucket=bucket, Key=manifests[0])["Body"].read().decode()
    entries = sorted(
        (e["inputSourceArn"], e["fileProcessingStatus"], e["processedRanges"])
        for e in (json.loads(x) for x in body.splitlines() if x.strip())
    )
    want = sorted([
        (f"arn:{partition}:s3:::{bucket}/{broken_key}", "PARTIALLY_PROCESSED", [[0, 0]]),
        (f"arn:{partition}:s3:::{bucket}/{clean_key}", "FULLY_PROCESSED", [[0, 1]]),
    ])
    assert entries == want, f"the manifest records {entries!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
