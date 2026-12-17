"""bulk-put-items-error-only-output-writes-no-condition-failure-report."""
from __future__ import annotations

import gzip
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bulk-put-items-error-only-output-writes-no-condition-failure-report"
GROUP = "bulk-put-items"
SERVICES = ["dynamodb"]

_FINISHED = {"COMPLETED", "COMPLETED_WITH_ERRORS", "CANCELLED", "FAILED"}
_RESIDENT = {"pk": {"S": "resident"}, "note": {"S": "kept"}}
_LINES = [
    {"Item": {"pk": {"S": "resident"}, "note": {"S": "incoming"}},
     "ConditionExpression": "attribute_not_exists(pk)"},
    {"Item": {"label": {"S": "keyless"}}},
    {"Item": {"pk": {"S": "newcomer"}, "note": {"S": "incoming"}},
     "ConditionExpression": "attribute_not_exists(pk)"},
]


def _ignore_missing(fn, *missing: str):
    """Teardown for ``fn``: a not-found code from ``missing`` means done, anything else raises."""

    def go() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return go


def _purge_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        batch = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if batch:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": batch, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _remove_table(ddb, table: str) -> None:
    ddb.delete_table(TableName=table)
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})


def _until_finished(ctx, ddb, arn: str) -> dict:
    """The bulk operation's description once its status is terminal; raises at the budget."""
    limit = time.monotonic() + max(30.0, (ctx.time_left() or 600.0) - 60.0)
    while True:
        desc = ddb.describe_bulk_operation(BulkOperationArn=arn)["BulkOperationDescription"]
        if desc["BulkOperationStatus"] in _FINISHED:
            return desc
        if time.monotonic() > limit:
            raise AssertionError(f"bulk operation never left {desc['BulkOperationStatus']!r}")
        time.sleep(2)


def _halt(ctx, ddb, arn: str) -> None:
    """Cleanup: cancel the run if it is still going, and wait for its terminal status."""
    state = ddb.describe_bulk_operation(BulkOperationArn=arn)["BulkOperationDescription"]
    if state["BulkOperationStatus"] == "IN_PROGRESS":
        ddb.cancel_bulk_operation(BulkOperationArn=arn)
    _until_finished(ctx, ddb, arn)


def _keys_under(s3, bucket: str, prefix: str) -> list:
    return [o["Key"] for page in s3.get_paginator("list_objects_v2").paginate(
        Bucket=bucket, Prefix=prefix) for o in page.get("Contents", [])]


@tags("axis:negative-delivery", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """With OutputType ERROR alone, an invalid record lands in the error report, while a record
    skipped by its own condition is written nowhere: no condition-check-failures object exists.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/BulkPutItems.Format.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/BulkPutItems.Output.html
    """
    ddb = ctx.client("dynamodb")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-bperr-").lower()[:63]
    table = ctx.unique_name("sim2real-bperr-")
    labels = [{"Key": "sim2real", "Value": CHECK}]

    placement = {}
    # CreateBucket in us-east-1 takes no LocationConstraint; every other Region needs one.
    if ctx.region != "us-east-1":
        placement["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **placement)
    ctx.on_cleanup(_ignore_missing(lambda: _purge_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": labels})

    ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST", Tags=labels,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
    )
    ctx.on_cleanup(_ignore_missing(lambda: _remove_table(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    ddb.put_item(TableName=table, Item=_RESIDENT)

    object_key = "src/batch.json"
    s3.put_object(Bucket=bucket, Key=object_key,
                  Body="".join(json.dumps(line) + "\n" for line in _LINES).encode())

    op = ddb.start_bulk_put_items(
        TableName=table,
        InputS3Configuration={"S3Bucket": bucket, "S3KeyPrefix": "src/",
                              "InputFormat": "DYNAMODB_JSON"},
        OutputS3Configuration={"S3Bucket": bucket, "S3KeyPrefix": "out",
                               "OutputType": ["ERROR"]},
    )["BulkOperationDescription"]
    arn = op["BulkOperationArn"]
    ctx.on_cleanup(_ignore_missing(lambda a=arn: _halt(ctx, ddb, a), "ResourceNotFoundException"))
    assert op["OutputS3Configuration"]["OutputType"] == ["ERROR"], (
        f"the started operation echoes OutputType {op['OutputS3Configuration']['OutputType']!r}"
    )

    done = _until_finished(ctx, ddb, arn)
    summary = (done["BulkOperationStatus"], done.get("FailedItemCount"),
               done.get("ProcessedItemCount"))
    assert summary == ("COMPLETED_WITH_ERRORS", 1, len(_LINES)), (
        f"(status, FailedItemCount, ProcessedItemCount) was {summary!r}, expected "
        f"('COMPLETED_WITH_ERRORS', 1, {len(_LINES)}): only the keyless record is a failure"
    )

    resident = ddb.get_item(TableName=table, Key={"pk": {"S": "resident"}},
                            ConsistentRead=True).get("Item")
    assert resident == _RESIDENT, f"the guarded item was overwritten: it now reads {resident!r}"
    newcomer = ddb.get_item(TableName=table, Key={"pk": {"S": "newcomer"}},
                            ConsistentRead=True).get("Item")
    assert newcomer == _LINES[2]["Item"], f"the insert-only newcomer reads {newcomer!r}"

    written = _keys_under(s3, bucket, "out")
    error_files = [k for k in written if "/errors/" in k]
    others = [k for k in written if k not in error_files]
    assert len(others) == 1 and others[0].endswith("/manifest-files.json"), (
        f"an ERROR-only run wrote {others!r} beside its error report; only the run's "
        f"manifest-files.json belongs there"
    )
    assert len(error_files) >= 1, f"no error report was written; the output holds {written!r}"
    rows = []
    for key in error_files:
        raw = gzip.decompress(s3.get_object(Bucket=bucket, Key=key)["Body"].read())
        rows += [json.loads(line) for line in raw.splitlines() if line]
    located = [r.get("itemLocation") for r in rows]
    assert located == [{"inputSourceArn": f"arn:aws:s3:::{bucket}/{object_key}", "itemIndex": 1}], (
        f"the error report locates {located!r}; only record 1, the keyless one, failed"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
