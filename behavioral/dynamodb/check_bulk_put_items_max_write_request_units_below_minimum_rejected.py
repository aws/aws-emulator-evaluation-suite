"""bulk-put-items-max-write-request-units-below-minimum-rejected."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bulk-put-items-max-write-request-units-below-minimum-rejected"
GROUP = "bulk-operations"
SERVICES = ["dynamodb"]

_FLOOR_UNITS = 1024
_RUN_WAIT_S = 600.0
_FINAL = ("COMPLETED", "COMPLETED_WITH_ERRORS", "CANCELLED", "FAILED")


def _within(ctx, cap_s: float) -> float:
    """Seconds a wait may take: ``cap_s``, cut to the runner's remaining time less a margin."""
    left = ctx.time_left()
    return cap_s if left is None else max(10.0, min(cap_s, left - 15.0))


def _refusal(call):
    """``(code, message)`` of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the start below the floor was accepted: {answer!r}")


def _empty_and_drop(s3, bucket: str) -> None:
    """Remove every object in ``bucket``, then the bucket; a vanished bucket is already gone."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _drop_table(ddb, table: str) -> None:
    try:
        ddb.delete_table(TableName=table)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 120}
    )


def _settle(ddb, arn: str, budget_s: float) -> dict:
    """Poll the operation until it reports a final status, raising when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        desc = ddb.describe_bulk_operation(BulkOperationArn=arn)["BulkOperationDescription"]
        if desc["BulkOperationStatus"] in _FINAL:
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(
                f"bulk operation still {desc['BulkOperationStatus']!r} after {budget_s:.0f}s"
            )
        time.sleep(2)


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


def _stop(ddb, arn: str, budget_s: float = 120.0) -> None:
    """Cancel the operation unless it already ended, and wait for its final status."""
    desc = ddb.describe_bulk_operation(BulkOperationArn=arn)["BulkOperationDescription"]
    if desc["BulkOperationStatus"] not in _FINAL:
        _cancel(ddb, arn, _FINAL)
    _settle(ddb, arn, budget_s)


def _start_args(table: str, bucket: str, prefix: str, units: int) -> dict:
    return {
        "TableName": table,
        "InputS3Configuration": {
            "S3Bucket": bucket, "S3KeyPrefix": prefix, "InputFormat": "DYNAMODB_JSON",
        },
        "OutputS3Configuration": {
            "S3Bucket": bucket, "S3KeyPrefix": f"report-{prefix}", "OutputType": ["ERROR"],
        },
        "MaxWriteRequestUnits": units,
    }


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data", "plane:control")
def run(ctx) -> None:
    """StartBulkPutItems refuses MaxWriteRequestUnits 1023 and starts nothing, while the floor
    value 1024 is accepted and its run writes exactly its own staged items to the table.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/BulkPutItems.Requesting.html
    """
    ddb = ctx.client("dynamodb")
    unchecked = ctx.client("dynamodb", config=Config(parameter_validation=False))
    s3 = ctx.client("s3")
    table = ctx.unique_name("sim2real-bpwru-")
    bucket = ctx.unique_name("sim2real-bpwru-")

    # S3 refuses a LocationConstraint naming us-east-1, its default Region.
    placement = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=bucket, **placement)
    ctx.on_cleanup(lambda: _empty_and_drop(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_table(ddb, table))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    staged = {
        "below/": ["below-a", "below-b"],
        "floor/": ["floor-a", "floor-b", "floor-c"],
    }
    for prefix, keys in staged.items():
        body = "".join(
            json.dumps({"Item": {"pk": {"S": k}, "origin": {"S": prefix}}}) + "\n" for k in keys
        )
        s3.put_object(Bucket=bucket, Key=f"{prefix}records.json", Body=body.encode())

    code, message = _refusal(
        lambda: unchecked.start_bulk_put_items(
            **_start_args(table, bucket, "below/", _FLOOR_UNITS - 1)
        )
    )
    assert (code, message) == (
        "ValidationException",
        "1 validation error detected: Value '1023' at 'maxWriteRequestUnits' failed to "
        "satisfy constraint: Member must have value greater than or equal to 1024",
    ), f"a start at 1023 write units was refused with {(code, message)!r}"

    started = ddb.start_bulk_put_items(**_start_args(table, bucket, "floor/", _FLOOR_UNITS))
    arn = started["BulkOperationDescription"]["BulkOperationArn"]
    ctx.on_cleanup(lambda op=arn: _stop(ddb, op))

    done = _settle(ddb, arn, _within(ctx, _RUN_WAIT_S))
    assert (done["BulkOperationStatus"], done.get("FailedItemCount")) == ("COMPLETED", 0), (
        f"the floor-value run ended {done['BulkOperationStatus']!r} with "
        f"{done.get('FailedItemCount')!r} failed items, {done.get('FailureCode')!r}"
    )
    assert done.get("MaxWriteRequestUnits") == _FLOOR_UNITS, (
        f"the run reports MaxWriteRequestUnits {done.get('MaxWriteRequestUnits')!r}, sent 1024"
    )
    assert done.get("ProcessedItemCount") == len(staged["floor/"]), (
        f"the run read {done.get('ProcessedItemCount')!r} records, staged 3"
    )

    keys = sorted(
        item["pk"]["S"]
        for page in ddb.get_paginator("scan").paginate(TableName=table, ConsistentRead=True)
        for item in page["Items"]
    )
    assert keys == sorted(staged["floor/"]), (
        f"the table holds keys {keys!r}; only the accepted run's records belong there"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
