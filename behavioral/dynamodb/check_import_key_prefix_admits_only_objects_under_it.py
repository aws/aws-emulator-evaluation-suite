"""import-key-prefix-admits-only-objects-under-it."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "import-key-prefix-admits-only-objects-under-it"
GROUP = "import-from-s3"
SERVICES = ["dynamodb"]

_TERMINAL = ("COMPLETED", "FAILED", "CANCELLED")
#: object key -> the item keys it carries; only the first two sit under the import prefix.
_OBJECTS = {
    "batch/2024/one.json": ["in-a", "in-b"],
    "batch/2024/two.json": ["in-c"],
    "batch/2025/three.json": ["out-d"],
    "batch/20240/four.json": ["out-e"],
}
_PREFIX = "batch/2024/"


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _make_bucket(ctx, s3) -> str:
    name = ctx.unique_name("sim2real-ddbpfx-").lower()
    req = {"Bucket": name}
    # us-east-1 is the one Region whose CreateBucket refuses a LocationConstraint
    if ctx.region != "us-east-1":
        req["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**req)
    ctx.on_cleanup(_teardown(lambda: _clear_bucket(s3, name), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _clear_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        doomed = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if doomed:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed})
    s3.delete_bucket(Bucket=bucket)


def _wait_terminal(ddb, arn: str, budget_s: float) -> dict:
    """Poll DescribeImport, backing off, until the import's status is terminal."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        desc = ddb.describe_import(ImportArn=arn)["ImportTableDescription"]
        if desc["ImportStatus"] in _TERMINAL:
            return desc
        if time.monotonic() + pause > deadline:
            raise AssertionError(f"import still {desc['ImportStatus']!r} after {budget_s:.0f}s")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _drop_imported_table(ddb, arn: str, table: str) -> None:
    _wait_terminal(ddb, arn, 240.0)
    try:
        ddb.delete_table(TableName=table)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 25}
    )


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """ImportTable reads only the objects whose keys begin with S3KeyPrefix: items in objects under
    a sibling prefix, including one that extends the prefix without its slash, never arrive.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/S3DataImport.HowItWorks.html
    """
    ddb = ctx.client("dynamodb")
    s3 = ctx.client("s3")
    bucket = _make_bucket(ctx, s3)
    table = ctx.unique_name("sim2real-ddbpfx-")

    for key, ids in _OBJECTS.items():
        body = "\n".join(
            json.dumps({"Item": {"id": {"S": i}, "src": {"S": key}}}) for i in ids
        )
        s3.put_object(Bucket=bucket, Key=key, Body=body.encode("utf-8"))

    started = ddb.import_table(
        S3BucketSource={"S3Bucket": bucket, "S3KeyPrefix": _PREFIX},
        InputFormat="DYNAMODB_JSON",
        InputCompressionType="NONE",
        TableCreationParameters={
            "TableName": table,
            "AttributeDefinitions": [{"AttributeName": "id", "AttributeType": "S"}],
            "KeySchema": [{"AttributeName": "id", "KeyType": "HASH"}],
            "BillingMode": "PAY_PER_REQUEST",
        },
    )["ImportTableDescription"]
    arn = started["ImportArn"]
    ctx.on_cleanup(lambda a=arn, t=table: _drop_imported_table(ddb, a, t))

    done = _wait_terminal(ddb, arn, max(60.0, (ctx.time_left() or 900.0) - 120.0))
    counts = (done["ImportStatus"], done["ProcessedItemCount"], done["ImportedItemCount"],
              done.get("ErrorCount", 0))
    assert counts == ("COMPLETED", 3, 3, 0), (
        f"(status, processed, imported, errors) was {counts!r}, expected ('COMPLETED', 3, 3, 0)"
    )

    seen = {}
    for page in ddb.get_paginator("scan").paginate(TableName=table, ConsistentRead=True):
        seen.update({i["id"]["S"]: i["src"]["S"] for i in page["Items"]})
    want = {i: k for k, ids in _OBJECTS.items() if k.startswith(_PREFIX) for i in ids}
    assert seen == want, f"the table holds {seen!r}, expected only the prefixed objects' {want!r}"

    for stray in ("out-d", "out-e"):
        got = ddb.get_item(TableName=table, Key={"id": {"S": stray}}, ConsistentRead=True)
        assert "Item" not in got, f"item {stray!r} from outside the prefix was imported: {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
