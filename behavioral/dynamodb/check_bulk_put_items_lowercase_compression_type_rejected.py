"""bulk-put-items-lowercase-compression-type-rejected."""
from __future__ import annotations

import gzip
import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bulk-put-items-lowercase-compression-type-rejected"
GROUP = "bulk-operations"
SERVICES = ["dynamodb"]

_LOAD_CAP_S = 1500.0
_IN = "case-in/"
_OUT = "case-out/"
_TERMINAL = {"COMPLETED", "COMPLETED_WITH_ERRORS", "CANCELLED", "FAILED"}
_RECORDS = [
    {"pk": {"S": "case-1"}, "v": {"N": "1"}},
    {"pk": {"S": "case-2"}, "v": {"S": "two"}},
]


def _refusal(call) -> tuple:
    """``(code, message)`` of the refusal ``call`` draws; a success is a failure of the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was accepted: {answer!r}")


def _cap(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(10.0, min(cap_s, left - 10.0))


def _purge_bucket(s3, bucket: str) -> None:
    """Delete each object then ``bucket``, retrying with backoff when a report lands late."""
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


def _purge_table(ddb, table: str) -> None:
    """Delete ``table``, waiting out an ending bulk operation that holds it in use."""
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


def _op(ddb, arn: str) -> dict:
    return ddb.describe_bulk_operation(BulkOperationArn=arn)["BulkOperationDescription"]


def _wind_down(ddb, arn: str) -> None:
    """Cancel the operation unless it has ended, then wait for a terminal status."""
    status = _op(ddb, arn)["BulkOperationStatus"]
    if status in _TERMINAL:
        return
    if status != "CANCELLING":
        ddb.cancel_bulk_operation(BulkOperationArn=arn)
    deadline = time.monotonic() + 60
    while _op(ddb, arn)["BulkOperationStatus"] not in _TERMINAL:
        if time.monotonic() > deadline:
            raise AssertionError("the bulk operation was not terminal 60 s after the cancel")
        time.sleep(2)


def _terminal(ddb, arn: str, budget_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        desc = _op(ddb, arn)
        if desc["BulkOperationStatus"] in _TERMINAL:
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(
                f"the operation is {desc['BulkOperationStatus']!r} after {budget_s:.0f} s"
            )
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """InputCompressionType is case-sensitive: 'gzip' draws a ValidationException and no item
    lands, and the same request with 'GZIP' and the same client token is then accepted and loads
    every record.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/BulkPutItems.Requesting.html
    """
    ddb = ctx.client("dynamodb")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-bpcase-")
    table = ctx.unique_name("sim2real-bpcase-")
    token = str(uuid.uuid4())

    placement = {}
    # A bucket outside us-east-1 must carry its Region as LocationConstraint.
    if ctx.region != "us-east-1":
        placement["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **placement)
    ctx.on_cleanup(lambda: _purge_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    body = "".join(json.dumps({"Item": r}) + "\n" for r in _RECORDS).encode()
    s3.put_object(Bucket=bucket, Key=f"{_IN}part.json.gz", Body=gzip.compress(body, mtime=0))

    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _purge_table(ddb, table))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )

    def start(compression: str):
        return ddb.start_bulk_put_items(
            ClientToken=token,
            TableName=table,
            InputS3Configuration={"S3Bucket": bucket, "S3KeyPrefix": _IN,
                                  "InputFormat": "DYNAMODB_JSON",
                                  "InputCompressionType": compression},
            OutputS3Configuration={"S3Bucket": bucket, "S3KeyPrefix": _OUT,
                                   "OutputType": ["ERROR"]},
        )["BulkOperationDescription"]

    got = _refusal(lambda: start("gzip"))
    assert got == ("ValidationException", (
        "1 validation error detected: Value 'gzip' at 'inputS3Configuration.inputCompressionType' "
        "failed to satisfy constraint: Member must satisfy enum value set: [ZSTD, NONE, GZIP]"
    )), f"a lowercase compression type drew {got!r}"

    count = ddb.scan(TableName=table, Select="COUNT", ConsistentRead=True)["Count"]
    assert count == 0, f"the refused start left {count} item(s) in the table"

    # The legal neighbour: the refused request with the enum's own spelling and the same token.
    accepted = start("GZIP")
    arn = accepted["BulkOperationArn"]
    ctx.on_cleanup(lambda op=arn: _wind_down(ddb, op))
    assert accepted["InputS3Configuration"]["InputCompressionType"] == "GZIP", (
        f"the accepted start reads back compression "
        f"{accepted['InputS3Configuration'].get('InputCompressionType')!r}"
    )

    done = _terminal(ddb, arn, _cap(ctx, _LOAD_CAP_S))
    assert done["BulkOperationStatus"] == "COMPLETED", (
        f"the GZIP run ended {done['BulkOperationStatus']!r}, failure "
        f"{done.get('FailureCode')!r}: {done.get('FailureMessage')!r}"
    )
    assert (done["ProcessedItemCount"], done["FailedItemCount"]) == (len(_RECORDS), 0), (
        f"processed/failed {(done['ProcessedItemCount'], done['FailedItemCount'])!r}, "
        f"staged {len(_RECORDS)}"
    )
    for rec in _RECORDS:
        item = ddb.get_item(TableName=table, Key={"pk": rec["pk"]}, ConsistentRead=True).get("Item")
        assert item == rec, f"item {rec['pk']['S']!r} reads back as {item!r}, staged {rec!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
