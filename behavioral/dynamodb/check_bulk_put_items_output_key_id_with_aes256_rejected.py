"""bulk-put-items-output-key-id-with-aes256-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bulk-put-items-output-key-id-with-aes256-rejected"
GROUP = "bulk-operations"
SERVICES = ["dynamodb"]

_RUN_WAIT_S = 600.0
_FINAL = ("COMPLETED", "COMPLETED_WITH_ERRORS", "CANCELLED", "FAILED")
_UNUSED_KEY_ID = "00000000-1111-4222-8333-444444444444"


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
    raise AssertionError(f"the start naming a key for AES256 output was accepted: {answer!r}")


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


def _request(table: str, bucket: str, prefix: str, sse: dict) -> dict:
    return {
        "TableName": table,
        "InputS3Configuration": {
            "S3Bucket": bucket, "S3KeyPrefix": prefix, "InputFormat": "DYNAMODB_JSON",
        },
        "OutputS3Configuration": {
            "S3Bucket": bucket, "S3KeyPrefix": f"out-{prefix}", "OutputType": ["ERROR"], **sse,
        },
    }


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data", "plane:control")
def run(ctx) -> None:
    """StartBulkPutItems refuses an output S3SseKmsKeyId beside S3SseAlgorithm AES256 and loads nothing,
    while the same request with AES256 alone starts and writes its staged items.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/BulkPutItems.Considerations.html
    """
    ddb = ctx.client("dynamodb")
    s3 = ctx.client("s3")
    table = ctx.unique_name("sim2real-bpsse-")
    bucket = ctx.unique_name("sim2real-bpsse-")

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

    staged = {"keyed/": ["keyed-1", "keyed-2"], "plain/": ["plain-1", "plain-2"]}
    for prefix, keys in staged.items():
        body = "".join(json.dumps({"Item": {"pk": {"S": k}}}) + "\n" for k in keys)
        s3.put_object(Bucket=bucket, Key=f"{prefix}part.json", Body=body.encode())

    key_arn = f"arn:aws:kms:{ctx.region}:{ctx.account}:key/{_UNUSED_KEY_ID}"
    code, message = _refusal(
        lambda: ddb.start_bulk_put_items(
            **_request(table, bucket, "keyed/", {"S3SseAlgorithm": "AES256", "S3SseKmsKeyId": key_arn})
        )
    )
    assert (code, message) == (
        "ValidationException",
        "Invalid Request: Cannot provide OutputS3Configuration.S3SseKmsKeyId when "
        "OutputS3Configuration.S3SseAlgorithm is 'AES256'",
    ), f"a key id beside AES256 was refused with {(code, message)!r}"

    started = ddb.start_bulk_put_items(**_request(table, bucket, "plain/", {"S3SseAlgorithm": "AES256"}))
    arn = started["BulkOperationDescription"]["BulkOperationArn"]
    ctx.on_cleanup(lambda op=arn: _stop(ddb, op))

    done = _settle(ddb, arn, _within(ctx, _RUN_WAIT_S))
    assert (done["BulkOperationStatus"], done.get("FailedItemCount")) == ("COMPLETED", 0), (
        f"the AES256 run ended {done['BulkOperationStatus']!r} with {done.get('FailedItemCount')!r} "
        f"failed items, {done.get('FailureCode')!r}"
    )
    output = done["OutputS3Configuration"]
    assert (output.get("S3SseAlgorithm"), output.get("S3SseKmsKeyId")) == ("AES256", None), (
        f"the run reports output encryption {output.get('S3SseAlgorithm')!r} with key "
        f"{'present' if output.get('S3SseKmsKeyId') else 'absent'}, sent AES256 alone"
    )

    keys = sorted(
        item["pk"]["S"]
        for page in ddb.get_paginator("scan").paginate(TableName=table, ConsistentRead=True)
        for item in page["Items"]
    )
    assert keys == sorted(staged["plain/"]), (
        f"the table holds keys {keys!r}; only the accepted run's records belong there"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
