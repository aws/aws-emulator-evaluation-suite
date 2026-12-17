"""bulk-put-items-record-with-undefined-condition-value-rejected."""
from __future__ import annotations

import gzip
import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bulk-put-items-record-with-undefined-condition-value-rejected"
GROUP = "bulk-operations"
SERVICES = ["dynamodb"]

_SOURCE_KEY = "feed/part-0.jsonl"
_REPORT_PREFIX = "report/"
_ENDED = ("COMPLETED", "COMPLETED_WITH_ERRORS", "CANCELLED", "FAILED")
_RUN_CAP_S = 1500.0

_GUARDED = {"id": {"S": "guarded"}, "state": {"S": "draft"}}
_TWIN = {"id": {"S": "twin"}, "state": {"S": "draft"}}
_GUARDED_NEXT = {"id": {"S": "guarded"}, "state": {"S": "published"}}
_TWIN_NEXT = {"id": {"S": "twin"}, "state": {"S": "published"}}

# The same guarded overwrite twice: the first names a value placeholder it never defines, the
# second defines it and its condition holds on the stored item.
_RECORDS = [
    {"Item": _GUARDED_NEXT, "ConditionExpression": "#s = :was",
     "ExpressionAttributeNames": {"#s": "state"}},
    {"Item": _TWIN_NEXT, "ConditionExpression": "#s = :was",
     "ExpressionAttributeNames": {"#s": "state"}, "ExpressionAttributeValues": {":was": {"S": "draft"}}},
]
_UNDEFINED = "An expression attribute value used in expression is not defined; attribute value: :was"


def _wait_cap(ctx, cap_s: float) -> float:
    """Seconds a wait may take: ``cap_s``, cut to what the runner has left minus a margin."""
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(10.0, min(cap_s, left - 15.0))


def _drop_bucket(s3, bucket: str, budget_s: float = 90.0) -> None:
    """Empty and delete ``bucket``; a report object written late sends it round again."""
    deadline = time.monotonic() + budget_s
    while True:
        listed = s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
        try:
            for page in listed:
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


def _drop_table(ddb, table: str, attempts: int = 8) -> None:
    """Delete ``table``, backing off while a finishing bulk operation still holds it."""
    pause = 1.0
    for attempt in range(attempts):
        try:
            ddb.delete_table(TableName=table)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ResourceInUseException" or attempt == attempts - 1:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 16.0)


def _stop_operation(ddb, arn: str, budget_s: float = 90.0) -> None:
    """Cancel ``arn`` if it is still running, then wait until it has ended."""
    deadline = time.monotonic() + budget_s
    cancelled = False
    while True:
        status = ddb.describe_bulk_operation(BulkOperationArn=arn)[
            "BulkOperationDescription"]["BulkOperationStatus"]
        if status in _ENDED:
            return
        if not cancelled and status != "CANCELLING":
            ddb.cancel_bulk_operation(BulkOperationArn=arn)
            cancelled = True
        if time.monotonic() > deadline:
            raise AssertionError(f"the bulk operation was still {status!r} when cleanup gave up")
        time.sleep(2)


def _await_end(ddb, arn: str, budget_s: float) -> dict:
    """The operation's description once it reports one of the ended statuses."""
    deadline = time.monotonic() + budget_s
    while True:
        desc = ddb.describe_bulk_operation(BulkOperationArn=arn)["BulkOperationDescription"]
        if desc["BulkOperationStatus"] in _ENDED:
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(
                f"the bulk operation had not ended after {budget_s:.0f}s: "
                f"{desc['BulkOperationStatus']!r}"
            )
        time.sleep(2)


def _jsonl(raw: bytes) -> list:
    """Rows of a JSON Lines report object, gunzipped when it is compressed."""
    if raw[:2] == b"\x1f\x8b":
        raw = gzip.decompress(raw)
    return [json.loads(line) for line in raw.decode().splitlines() if line.strip()]


@tags("axis:rejection", "cap:c2", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A bulk put record whose condition uses an undefined value placeholder is refused as an error:
    it counts in FailedItemCount, its item stays as stored and no condition-check failure is
    reported, while the same record with the placeholder defined overwrites its item.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/BulkPutItems.Format.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/BulkPutItems.Output.html
    """
    ddb = ctx.client("dynamodb")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-bpundef-")
    table = ctx.unique_name("sim2real-bpundef-")

    placement = {}
    # CreateBucket in us-east-1 takes no LocationConstraint; every other Region needs one.
    if ctx.region != "us-east-1":
        placement["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **placement)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    body = "\n".join(json.dumps(r, separators=(",", ":")) for r in _RECORDS) + "\n"
    s3.put_object(Bucket=bucket, Key=_SOURCE_KEY, Body=body.encode())

    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_table(ddb, table))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 120}
    )
    for seed in (_GUARDED, _TWIN):
        ddb.put_item(TableName=table, Item=seed)

    started = ddb.start_bulk_put_items(
        ClientToken=str(uuid.uuid4()),
        TableName=table,
        InputS3Configuration={"S3Bucket": bucket, "S3KeyPrefix": _SOURCE_KEY,
                              "InputFormat": "DYNAMODB_JSON", "InputCompressionType": "NONE"},
        OutputS3Configuration={"S3Bucket": bucket, "S3KeyPrefix": _REPORT_PREFIX,
                               "OutputType": ["ERROR", "CONDITION_CHECK_FAILURE"]},
    )["BulkOperationDescription"]
    op_arn = started["BulkOperationArn"]
    ctx.on_cleanup(lambda arn=op_arn: _stop_operation(ddb, arn))

    final = _await_end(ddb, op_arn, _wait_cap(ctx, _RUN_CAP_S))
    outcome = (final["BulkOperationStatus"], final.get("ProcessedItemCount"), final.get("FailedItemCount"))
    assert outcome == ("COMPLETED_WITH_ERRORS", 2, 1), (
        f"status, processed and failed were {outcome!r}; expected one refused record of two "
        f"({final.get('FailureCode')!r} {final.get('FailureMessage')!r})"
    )

    def stored(key: str):
        return ddb.get_item(TableName=table, Key={"id": {"S": key}}, ConsistentRead=True).get("Item")

    assert stored("guarded") == _GUARDED, (
        f"the item behind the refused record reads {stored('guarded')!r}, expected {_GUARDED!r}"
    )
    assert stored("twin") == _TWIN_NEXT, (
        f"the item behind the well-formed record reads {stored('twin')!r}, expected {_TWIN_NEXT!r}"
    )

    objects = [o["Key"] for page in s3.get_paginator("list_objects_v2").paginate(
        Bucket=bucket, Prefix=_REPORT_PREFIX) for o in page.get("Contents", [])]
    unmet = [k for k in objects if "/condition-check-failures/" in k]
    errors = [k for k in objects if "/errors/" in k]
    assert (len(unmet), len(errors)) == (0, 1), (
        f"{len(unmet)} condition-check and {len(errors)} error report objects among {len(objects)}"
    )
    partition = op_arn.split(":", 2)[1]
    source = f"arn:{partition}:s3:::{bucket}/{_SOURCE_KEY}"
    failed = _jsonl(s3.get_object(Bucket=bucket, Key=errors[0])["Body"].read())
    seen = [(r["itemLocation"]["inputSourceArn"], r["itemLocation"].get("itemIndex"),
             r.get("errorMessages")) for r in failed]
    want = [(source, 0, [_UNDEFINED])]
    assert seen == want, f"the error report holds {seen!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
