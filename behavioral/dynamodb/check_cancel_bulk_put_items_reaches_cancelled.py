"""cancel-bulk-put-items-reaches-cancelled."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cancel-bulk-put-items-reaches-cancelled"
GROUP = "lifecycle"
SERVICES = ["dynamodb", "s3"]

_SOURCE_PREFIX = "source/"
_RESULT_PREFIX = "results/"
# The cancel is the next request after the start; a few hundred rows keep the operation
# running well past that one round trip, so an accepted cancel is the expected answer.
_ROWS = 500
_SETTLED = ("COMPLETED", "COMPLETED_WITH_ERRORS", "CANCELLED", "FAILED")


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


def _remove_bucket(s3, bucket: str) -> None:
    """Delete every object under ``bucket``, then the bucket itself."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for entry in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=entry["Key"])
    s3.delete_bucket(Bucket=bucket)


def _remove_table(ddb, table: str) -> None:
    ddb.delete_table(TableName=table)
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )


def _settle(ctx, ddb, operation: str) -> dict:
    """Poll the operation's description until its status is terminal, within the check's time."""
    budget_s = max(30.0, min(300.0, ctx.time_left() - 60.0))
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        found = ddb.describe_bulk_operation(BulkOperationArn=operation)["BulkOperationDescription"]
        if found["BulkOperationStatus"] in _SETTLED:
            return found
        if time.monotonic() > deadline:
            raise AssertionError(
                f"the operation still reports {found['BulkOperationStatus']!r} after {budget_s:.0f}s"
            )
        time.sleep(pause)
        pause = min(pause * 2, 8.0)


def _wind_down(ctx, ddb, operation: str) -> None:
    """Cancel ``operation`` if it is still running, then wait until it settles."""
    status = ddb.describe_bulk_operation(BulkOperationArn=operation)["BulkOperationDescription"]
    if status["BulkOperationStatus"] == "IN_PROGRESS":
        ddb.cancel_bulk_operation(BulkOperationArn=operation)
    _settle(ctx, ddb, operation)


def _listed_as(ddb, operation: str, wanted: str) -> list:
    """The listing's entries for ``operation``, polled a bounded number of times until one says
    ``wanted``; the listing may trail the description."""
    for attempt in range(8):
        entries = [
            entry
            for page in ddb.get_paginator("list_bulk_operations").paginate()
            for entry in page["BulkOperationsSummaryList"]
            if entry["BulkOperationArn"] == operation
        ]
        if [e["BulkOperationStatus"] for e in entries] == [wanted]:
            return entries
        time.sleep(2 ** min(attempt, 3))
    return entries


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A cancelled bulk put answers CANCELLING for its own ARN, then settles CANCELLED with code
    RequestCancelled and an end time the listing repeats; the table keeps only processed rows,
    each as the source wrote it.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_CancelBulkOperation.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/BulkPutItems.Requesting.html
    """
    ddb = ctx.client("dynamodb")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-bpcancel-")
    table = ctx.unique_name("sim2real-behav-bpcancel-")

    where = {}
    if ctx.region != "us-east-1":
        where["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_teardown(lambda: _remove_bucket(s3, bucket), "NoSuchBucket"))

    lines = [
        json.dumps({"Item": {"order": {"S": f"ord-{n:04d}"}, "qty": {"N": str(n + 1)}}})
        for n in range(_ROWS)
    ]
    s3.put_object(Bucket=bucket, Key=f"{_SOURCE_PREFIX}orders.json",
                  Body=("\n".join(lines) + "\n").encode())

    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "order", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "order", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _remove_table(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    started = ddb.start_bulk_put_items(
        TableName=table,
        InputS3Configuration={
            "S3Bucket": bucket,
            "S3KeyPrefix": _SOURCE_PREFIX,
            "InputFormat": "DYNAMODB_JSON",
        },
        OutputS3Configuration={
            "S3Bucket": bucket,
            "S3KeyPrefix": _RESULT_PREFIX,
            "OutputType": ["ERROR"],
        },
    )["BulkOperationDescription"]
    operation = started["BulkOperationArn"]
    # A running operation keeps the table in use, so it settles before the table is deleted.
    ctx.on_cleanup(lambda: _wind_down(ctx, ddb, operation))
    shape = rf"^arn:aws:dynamodb:{re.escape(ctx.region)}:{ctx.account}:bulk-operation/[0-9]+-[0-9a-f]+$"
    assert re.match(shape, operation), (
        f"the start returned an operation handle of the wrong shape ({len(operation)} chars)"
    )

    cancelled = ddb.cancel_bulk_operation(BulkOperationArn=operation)
    assert cancelled["BulkOperationArn"] == operation, (
        "the cancel answered for a different operation than the one it named"
    )
    assert cancelled["BulkOperationStatus"] == "CANCELLING", (
        f"an accepted cancel reported status {cancelled['BulkOperationStatus']!r}, not CANCELLING"
    )

    settled = _settle(ctx, ddb, operation)
    assert settled["BulkOperationStatus"] == "CANCELLED", (
        f"the cancelled operation settled as {settled['BulkOperationStatus']!r}"
    )
    assert settled.get("FailureCode") == "RequestCancelled", (
        f"the cancelled operation carries failure code {settled.get('FailureCode')!r}"
    )
    assert "EndTime" in settled and settled["EndTime"] >= settled["StartTime"], (
        f"the settled operation's end time {settled.get('EndTime')!r} does not follow its start "
        f"{settled['StartTime']!r}"
    )
    assert [d["TableName"] for d in settled["TableDetails"]] == [table], (
        f"the operation names tables {[d['TableName'] for d in settled['TableDetails']]!r}"
    )
    assert settled["FailedItemCount"] == 0, (
        f"a cancel of {_ROWS} valid rows reports {settled['FailedItemCount']!r} failed"
    )

    # Cancellation keeps what was already written: every stored row is a source row, unchanged,
    # and there are no more of them than the operation reports processed.
    stored = [
        item
        for page in ddb.get_paginator("scan").paginate(TableName=table, ConsistentRead=True)
        for item in page["Items"]
    ]
    source = {f"ord-{n:04d}": str(n + 1) for n in range(_ROWS)}
    strays = [
        item for item in stored
        if set(item) != {"order", "qty"} or source.get(item["order"]["S"]) != item["qty"].get("N")
    ]
    assert not strays, f"{len(strays)} stored rows do not match a source row"
    assert len(stored) <= settled["ProcessedItemCount"], (
        f"the table holds {len(stored)} rows but the operation reports "
        f"{settled['ProcessedItemCount']!r} processed"
    )

    listed = _listed_as(ddb, operation, "CANCELLED")
    assert [e["BulkOperationStatus"] for e in listed] == ["CANCELLED"], (
        f"the account listing reports {[e['BulkOperationStatus'] for e in listed]!r} for it"
    )
    assert listed[0].get("EndTime") == settled["EndTime"], (
        f"the listing's end time {listed[0].get('EndTime')!r} differs from the description's "
        f"{settled['EndTime']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
