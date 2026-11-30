"""import-target-table-is-creating-and-unwritable-until-import-ends."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "import-target-table-is-creating-and-unwritable-until-import-ends"
GROUP = "import"
SERVICES = ["dynamodb", "s3"]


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


def _budget_s(ctx, cap_s: float) -> float:
    """cap_s, bounded by the runner's remaining time less 5 s so a wait fails with its own message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _describe_table_status(ddb, name: str) -> str:
    """DescribeTable right after the table is created can answer ResourceNotFoundException
    because the lookup is eventually consistent; retry a bounded number of times."""
    deadline = time.monotonic() + 60
    while True:
        try:
            return ddb.describe_table(TableName=name)["Table"]["TableStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or time.monotonic() > deadline:
                raise
            time.sleep(2)


def expect_error(fn, code: str, message: str):
    """Assert ``fn()`` raises exactly ``(code, message)``."""
    try:
        result = fn()
    except ClientError as exc:
        got = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    raise AssertionError(f"expected {code} but the call succeeded: {result!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """While ImportTable is IN_PROGRESS its new table is CREATING and refuses writes; once the
    import completes the table is ACTIVE and holds exactly the imported rows.

    Reference: https://aws.amazon.com/blogs/database/amazon-dynamodb-can-now-import-amazon-s3-data-into-a-new-table/
    """
    ddb = ctx.client("dynamodb")
    s3 = ctx.client("s3")
    name = ctx.unique_name("sim2real-behav-impst-")
    _bucket(ctx, s3, name)
    ctx.on_cleanup(_empty_bucket(s3, name))
    s3.put_object(Bucket=name, Key="in/rows.csv", Body=b"pk,v\na,1\nb,2\nc,3\n")

    imp = ddb.import_table(
        S3BucketSource={"S3Bucket": name, "S3KeyPrefix": "in/"}, InputFormat="CSV",
        TableCreationParameters={
            "TableName": name, "BillingMode": "PAY_PER_REQUEST",
            "AttributeDefinitions": [{"AttributeName": "pk", "AttributeType": "S"}],
            "KeySchema": [{"AttributeName": "pk", "KeyType": "HASH"}],
        },
    )["ImportTableDescription"]
    import_arn = imp["ImportArn"]
    ctx.on_cleanup(_delete_table(ddb, name, import_arn))

    status = _describe_table_status(ddb, name)
    assert status == "CREATING", f"the import's target table is {status!r} while the import runs"
    not_found = ("ResourceNotFoundException", "Requested resource not found")
    expect_error(lambda: ddb.put_item(TableName=name, Item={"pk": {"S": "written-during-import"}}), *not_found)

    deadline = time.monotonic() + _budget_s(ctx, 1500)
    while True:
        desc = ddb.describe_import(ImportArn=import_arn)["ImportTableDescription"]
        if desc["ImportStatus"] != "IN_PROGRESS":
            break
        assert time.monotonic() < deadline, "the import never left IN_PROGRESS"
        time.sleep(2)
    assert desc["ImportStatus"] == "COMPLETED", f"the import ended {desc['ImportStatus']!r}: {desc!r}"
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150})
    keys = sorted(i["pk"]["S"] for i in ddb.scan(TableName=name, ConsistentRead=True)["Items"])
    assert keys == ["a", "b", "c"], f"the imported table holds keys {keys!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
