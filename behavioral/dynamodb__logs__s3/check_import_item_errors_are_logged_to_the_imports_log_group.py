"""import-item-errors-are-logged-to-the-imports-log-group."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "import-item-errors-are-logged-to-the-imports-log-group"
GROUP = "import"
SERVICES = ["dynamodb", "logs", "s3"]

_LOG_GROUP = "/aws-dynamodb/imports"


def _empty_bucket(s3, bucket: str):
    """A cleanup that empties and deletes the bucket; only NoSuchBucket means it is gone."""

    def run_empty() -> None:
        try:
            for obj in s3.list_objects_v2(Bucket=bucket).get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
            s3.delete_bucket(Bucket=bucket)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise

    return run_empty


def _delete_table(ddb, table: str, import_arn: str):
    """A cleanup that lets the import end, then deletes its table and waits until it is gone."""

    def run_delete() -> None:
        deadline = time.monotonic() + 840
        while ddb.describe_import(ImportArn=import_arn)["ImportTableDescription"]["ImportStatus"] == "IN_PROGRESS":
            if time.monotonic() > deadline:
                raise TimeoutError(f"import {import_arn} still IN_PROGRESS 840 s into its cleanup")
            time.sleep(5)
        while True:
            try:
                status = ddb.describe_table(TableName=table)["Table"]["TableStatus"]
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            if status != "CREATING":
                break
            if time.monotonic() > deadline:
                raise TimeoutError(f"table {table} still CREATING after its import ended")
            time.sleep(5)
        try:
            ddb.delete_table(TableName=table)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            return
        ddb.get_waiter("table_not_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 150})

    return run_delete


def _bucket(ctx, s3, name: str) -> None:
    params = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=name, **params)


def _import_streams(logs, import_id: str) -> list:
    try:
        pages = logs.get_paginator("describe_log_streams").paginate(
            logGroupName=_LOG_GROUP, logStreamNamePrefix=import_id)
        return [s["logStreamName"] for p in pages for s in p["logStreams"]]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return []
        raise


def _budget_s(ctx, cap_s: float) -> float:
    """cap_s, bounded by the runner's remaining time less 5 s so a wait fails with its own message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


@tags("axis:rejection", "cap:c2", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """An import with rows that fail validation names the /aws-dynamodb/imports log group in
    CloudWatchLogGroupArn and writes log streams for that import there.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/S3DataImport.Validation.html
    """
    ddb = ctx.client("dynamodb")
    s3 = ctx.client("s3")
    logs = ctx.client("logs")
    name = ctx.unique_name("sim2real-behav-implog-")
    _bucket(ctx, s3, name)
    ctx.on_cleanup(_empty_bucket(s3, name))
    body = (b'{"Item":{"pk":{"S":"ok-1"}}}\n'
            b'{"Item":{"other":{"S":"no key"}}}\n'
            b'{"Item":{"pk":{"S":"ok-2"}}}\n')
    s3.put_object(Bucket=name, Key="in/items.json", Body=body)

    imp = ddb.import_table(
        S3BucketSource={"S3Bucket": name, "S3KeyPrefix": "in/"}, InputFormat="DYNAMODB_JSON",
        TableCreationParameters={
            "TableName": name, "BillingMode": "PAY_PER_REQUEST",
            "AttributeDefinitions": [{"AttributeName": "pk", "AttributeType": "S"}],
            "KeySchema": [{"AttributeName": "pk", "KeyType": "HASH"}],
        },
    )["ImportTableDescription"]
    import_arn = imp["ImportArn"]
    ctx.on_cleanup(_delete_table(ddb, name, import_arn))
    import_id = import_arn.rsplit("/", 1)[-1]

    deadline = time.monotonic() + _budget_s(ctx, 1500)
    while True:
        desc = ddb.describe_import(ImportArn=import_arn)["ImportTableDescription"]
        if desc["ImportStatus"] != "IN_PROGRESS":
            break
        assert time.monotonic() < deadline, "the import never left IN_PROGRESS"
        time.sleep(2)
    assert desc["ErrorCount"] == 1, f"ErrorCount is {desc.get('ErrorCount')!r} for one keyless row"
    want_arn = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{_LOG_GROUP}:*"
    assert desc.get("CloudWatchLogGroupArn") == want_arn, (
        f"CloudWatchLogGroupArn is {desc.get('CloudWatchLogGroupArn')!r}, expected {want_arn!r}"
    )
    log_deadline = time.monotonic() + _budget_s(ctx, 300)
    streams = []
    while not streams and time.monotonic() < log_deadline:
        streams = _import_streams(logs, import_id)
        if not streams:
            time.sleep(2)
    assert streams, f"no log stream for import {import_id} in {_LOG_GROUP} after the import ended"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
