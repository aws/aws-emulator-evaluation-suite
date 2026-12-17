"""start-bulk-put-items-input-without-bucket-or-format-rejected."""
from __future__ import annotations

import json
import time
import uuid

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-bulk-put-items-input-without-bucket-or-format-rejected"
GROUP = "bulk-operations"
SERVICES = ["dynamodb"]

_DONE = {"COMPLETED", "COMPLETED_WITH_ERRORS", "CANCELLED", "FAILED"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """(code, message) of the error ``fn`` raises; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the start was accepted instead of refused: {result!r}")


def _remove_bucket(s3, bucket: str) -> None:
    """Empty and delete the bucket; a report object landing late is retried with backoff."""
    for attempt in range(7):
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
            if code != "BucketNotEmpty" or attempt == 6:
                raise
            time.sleep(min(2 ** attempt, 20))


def _remove_table(ddb, name: str) -> None:
    _teardown(lambda: ddb.delete_table(TableName=name), "ResourceNotFoundException")()
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150})


def _until_terminal(ddb, arn: str, budget_s: float) -> dict:
    """Describe the operation with backoff until its status is terminal; raise at the deadline."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        desc = ddb.describe_bulk_operation(BulkOperationArn=arn)["BulkOperationDescription"]
        if desc["BulkOperationStatus"] in _DONE:
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(
                f"bulk operation still {desc['BulkOperationStatus']!r} after {budget_s:.0f}s")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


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


def _settle(ddb, arn: str) -> None:
    """Cancel the operation if it still runs, then wait until it is terminal."""
    desc = ddb.describe_bulk_operation(BulkOperationArn=arn)["BulkOperationDescription"]
    if desc["BulkOperationStatus"] not in _DONE:
        _cancel(ddb, arn, _DONE, "ResourceNotFoundException")
    _until_terminal(ddb, arn, 240.0)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """StartBulkPutItems refuses an input configuration missing S3Bucket or InputFormat, starts
    nothing on the table, and the same request carrying both then loads the staged items.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/BulkPutItems.Requesting.html
    """
    ddb = ctx.client("dynamodb")
    # The SDK would refuse the missing required members before sending; the service must judge.
    raw = ctx.client("dynamodb", config=Config(parameter_validation=False))
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-bpi-req-")
    table = ctx.unique_name("sim2real-bpi-req-")

    where = {}
    if ctx.region != "us-east-1":
        where["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(lambda: _remove_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket,
                          Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    rows = {"kestrel": "7", "osprey": "11"}
    body = "".join(json.dumps({"Item": {"pk": {"S": k}, "n": {"N": v}}}) + "\n"
                   for k, v in rows.items())
    s3.put_object(Bucket=bucket, Key="src/part-0.json", Body=body.encode())

    ddb.create_table(TableName=table, KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
                     AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
                     BillingMode="PAY_PER_REQUEST", Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: _remove_table(ddb, table))
    ddb.get_waiter("table_exists").wait(TableName=table,
                                        WaiterConfig={"Delay": 2, "MaxAttempts": 120})

    full_input = {"S3Bucket": bucket, "S3KeyPrefix": "src/", "InputFormat": "DYNAMODB_JSON"}
    output = {"S3Bucket": bucket, "S3KeyPrefix": "report/", "OutputType": ["ERROR"]}

    no_bucket = {k: v for k, v in full_input.items() if k != "S3Bucket"}
    got = _refusal(lambda: raw.start_bulk_put_items(
        ClientToken=str(uuid.uuid4()), TableName=table,
        InputS3Configuration=no_bucket, OutputS3Configuration=output))
    assert got == ("ValidationException",
                   "1 validation error detected: Value null at 'inputS3Configuration.s3Bucket' "
                   "failed to satisfy constraint: Member must not be null"), (
        f"an input configuration without S3Bucket was answered {got!r}")

    no_format = {k: v for k, v in full_input.items() if k != "InputFormat"}
    got = _refusal(lambda: raw.start_bulk_put_items(
        ClientToken=str(uuid.uuid4()), TableName=table,
        InputS3Configuration=no_format, OutputS3Configuration=output))
    assert got == ("ValidationException",
                   "1 validation error detected: Value null at 'inputS3Configuration.inputFormat' "
                   "failed to satisfy constraint: Member must not be null"), (
        f"an input configuration without InputFormat was answered {got!r}")

    held = ddb.scan(TableName=table, ConsistentRead=True)["Items"]
    assert held == [], f"the refused starts wrote items into the table: {held!r}"

    # A table runs one bulk put at a time, so this start succeeding also shows that neither
    # refused request left an operation running on it.
    desc = ddb.start_bulk_put_items(
        ClientToken=str(uuid.uuid4()), TableName=table,
        InputS3Configuration=full_input, OutputS3Configuration=output)["BulkOperationDescription"]
    arn = desc["BulkOperationArn"]
    ctx.on_cleanup(lambda a=arn: _settle(ddb, a))

    left = ctx.time_left()
    left = 900.0 if left is None else left
    final = _until_terminal(ddb, arn, max(60.0, left - 150.0))
    assert (final["BulkOperationStatus"], final.get("FailedItemCount")) == ("COMPLETED", 0), (
        f"the complete request ended {final['BulkOperationStatus']!r} with "
        f"{final.get('FailedItemCount')!r} failed, code {final.get('FailureCode')!r}")

    items = ddb.scan(TableName=table, ConsistentRead=True)["Items"]
    loaded = {i["pk"]["S"]: i["n"]["N"] for i in items}
    assert loaded == rows, f"the complete request loaded {loaded!r}, expected {rows!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
