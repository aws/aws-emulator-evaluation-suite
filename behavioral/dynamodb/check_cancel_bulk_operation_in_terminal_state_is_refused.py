"""cancel-bulk-operation-in-terminal-state-is-refused."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cancel-bulk-operation-in-terminal-state-is-refused"
GROUP = "state"
SERVICES = ["dynamodb", "s3"]

_FINAL = {"COMPLETED", "COMPLETED_WITH_ERRORS", "CANCELLED", "FAILED"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises unless AWS answers one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _drop_table(ddb, table: str) -> None:
    ddb.delete_table(TableName=table)
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )


def _until_final(ctx, ddb, arn: str) -> dict:
    """The operation's description once its status is final, polled within the check's time."""
    limit_s = max(30.0, min(300.0, ctx.time_left() - 60.0))
    stop = time.monotonic() + limit_s
    pause = 1.0
    while True:
        desc = ddb.describe_bulk_operation(BulkOperationArn=arn)["BulkOperationDescription"]
        if desc["BulkOperationStatus"] in _FINAL:
            return desc
        if time.monotonic() > stop:
            raise AssertionError(
                f"after {limit_s:.0f}s the operation is still {desc['BulkOperationStatus']!r}"
            )
        time.sleep(pause)
        pause = min(pause * 2, 8.0)


def _stop_if_running(ctx, ddb, arn: str) -> None:
    """Cancel ``arn`` while it still runs, then wait for it to reach a final status."""
    desc = ddb.describe_bulk_operation(BulkOperationArn=arn)["BulkOperationDescription"]
    if desc["BulkOperationStatus"] == "IN_PROGRESS":
        ddb.cancel_bulk_operation(BulkOperationArn=arn)
    _until_final(ctx, ddb, arn)


def _refusal(fn) -> tuple:
    """The (code, message) ``fn`` is refused with; an unexpected success raises, naming it."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A cancel of a bulk operation that already settled as CANCELLED is refused with a
    ValidationException naming its final status and leaves that outcome untouched, while the
    same cancel sent while the operation ran was accepted.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_CancelBulkOperation.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/BulkPutItems.Requesting.html
    """
    ddb = ctx.client("dynamodb")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-bpfinal-")
    table = ctx.unique_name("sim2real-behav-bpfinal-")

    location = {}
    if ctx.region != "us-east-1":
        location["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **location)
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))

    rows = "".join(
        json.dumps({"Item": {"sku": {"S": f"sku-{n:03d}"}, "label": {"S": f"crate {n}"}}}) + "\n"
        for n in range(25)
    )
    s3.put_object(Bucket=bucket, Key="load/batch-1.json", Body=rows.encode())

    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "sku", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "sku", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _drop_table(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    arn = ddb.start_bulk_put_items(
        TableName=table,
        InputS3Configuration={"S3Bucket": bucket, "S3KeyPrefix": "load/", "InputFormat": "DYNAMODB_JSON"},
        OutputS3Configuration={"S3Bucket": bucket, "S3KeyPrefix": "report/", "OutputType": ["ERROR"]},
    )["BulkOperationDescription"]["BulkOperationArn"]
    # The table stays in use until the operation is final, so it must settle before the table goes.
    ctx.on_cleanup(lambda: _stop_if_running(ctx, ddb, arn))
    prefix = f"arn:aws:dynamodb:{ctx.region}:{ctx.account}:bulk-operation/"
    assert arn.startswith(prefix) and len(arn) > len(prefix), (
        f"the start returned a handle that is not a bulk-operation ARN ({len(arn)} chars)"
    )

    # Positive control: the cancel of the running operation is accepted.
    accepted = ddb.cancel_bulk_operation(BulkOperationArn=arn)
    assert accepted["BulkOperationStatus"] == "CANCELLING", (
        f"the cancel of the running operation answered {accepted['BulkOperationStatus']!r}"
    )
    final = _until_final(ctx, ddb, arn)
    assert final["BulkOperationStatus"] == "CANCELLED", (
        f"the cancelled operation reached {final['BulkOperationStatus']!r}, not CANCELLED"
    )

    code, message = _refusal(lambda: ddb.cancel_bulk_operation(BulkOperationArn=arn))
    assert code == "ValidationException", (
        f"a cancel of the CANCELLED operation was refused with {code!r}: {message!r}"
    )
    assert message == "Invalid Request: Operation already in terminal state: CANCELLED", (
        f"the refusal of a second cancel carried message {message!r}"
    )

    after = ddb.describe_bulk_operation(BulkOperationArn=arn)["BulkOperationDescription"]
    assert after["BulkOperationStatus"] == "CANCELLED", (
        f"after the refused cancel the operation reports {after['BulkOperationStatus']!r}"
    )
    assert after.get("FailureCode") == final.get("FailureCode") == "RequestCancelled", (
        f"failure code moved from {final.get('FailureCode')!r} to {after.get('FailureCode')!r}"
    )
    assert after.get("EndTime") == final.get("EndTime"), (
        f"the refused cancel moved the end time from {final.get('EndTime')!r} "
        f"to {after.get('EndTime')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
