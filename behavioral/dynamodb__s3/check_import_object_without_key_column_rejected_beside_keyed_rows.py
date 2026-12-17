"""import-object-without-key-column-rejected-beside-keyed-rows."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "import-object-without-key-column-rejected-beside-keyed-rows"
GROUP = "import-validation"
SERVICES = ["dynamodb", "s3"]

_TAG = {"Key": "sim2real", "Value": CHECK}
_KEYED_ROWS = {"ivy-01": "teal", "ivy-02": "amber", "ivy-03": "slate"}
_UNKEYED_ROWS = [("teal", "small"), ("amber", "large")]
_TERMINAL = {"COMPLETED", "FAILED", "CANCELLED"}


def _budget_s(ctx, cap_s: float) -> float:
    """At most cap_s, and 10 s inside what the runner still allows, so a wait fails on its own."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 10.0))


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _drop_table(ctx, ddb, name: str) -> None:
    """Deletes the imported table once it accepts a delete, and waits until it is gone."""
    deadline = time.monotonic() + _budget_s(ctx, 240)
    while True:
        try:
            ddb.delete_table(TableName=name)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            # A table still being built by its import refuses a delete until the import ends.
            if code != "ResourceInUseException" or time.monotonic() > deadline:
                raise
        time.sleep(2)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 110}
    )


def _import_settled(ctx, ddb, arn: str) -> dict:
    deadline = time.monotonic() + _budget_s(ctx, 1500)
    while True:
        desc = ddb.describe_import(ImportArn=arn)["ImportTableDescription"]
        if desc["ImportStatus"] in _TERMINAL:
            return desc
        assert time.monotonic() < deadline, (
            f"the import was still {desc['ImportStatus']!r} when its wait ran out"
        )
        time.sleep(2)


def _active_table(ctx, ddb, name: str) -> dict:
    deadline = time.monotonic() + _budget_s(ctx, 300)
    while True:
        table = ddb.describe_table(TableName=name)["Table"]
        if table["TableStatus"] == "ACTIVE":
            return table
        assert time.monotonic() < deadline, (
            f"table {name} was still {table['TableStatus']!r} after its import ended"
        )
        time.sleep(2)


def _scan_keys(ddb, name: str) -> dict:
    found = {}
    for page in ddb.get_paginator("scan").paginate(TableName=name, ConsistentRead=True):
        for item in page["Items"]:
            found[item["pk"]["S"]] = item.get("colour", {}).get("S")
    return found


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An import whose prefix holds a CSV object lacking the key column skips each of its rows as
    an item validation error, while the keyed object's rows load: the job ends FAILED with
    ItemValidationError and the new table holds exactly the keyed rows.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/S3DataImport.Validation.html
    """
    s3 = ctx.client("s3")
    ddb = ctx.client("dynamodb")
    bucket = ctx.unique_name("sim2real-xsvc-ddbimp-")
    table = ctx.unique_name("sim2real-xsvc-ddbimp-")

    # us-east-1 is S3's default location and refuses an explicit LocationConstraint naming it.
    create = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **create)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [_TAG]})

    keyed = "pk,colour\n" + "".join(f"{k},{v}\n" for k, v in _KEYED_ROWS.items())
    unkeyed = "colour,size\n" + "".join(f"{c},{s}\n" for c, s in _UNKEYED_ROWS)
    s3.put_object(Bucket=bucket, Key="rows/keyed.csv", Body=keyed.encode())
    s3.put_object(Bucket=bucket, Key="rows/unkeyed.csv", Body=unkeyed.encode())

    started = ddb.import_table(
        S3BucketSource={"S3Bucket": bucket, "S3KeyPrefix": "rows/"},
        InputFormat="CSV",
        InputCompressionType="NONE",
        TableCreationParameters={
            "TableName": table,
            "AttributeDefinitions": [{"AttributeName": "pk", "AttributeType": "S"}],
            "KeySchema": [{"AttributeName": "pk", "KeyType": "HASH"}],
            "BillingMode": "PAY_PER_REQUEST",
        },
    )["ImportTableDescription"]
    ctx.on_cleanup(lambda: _drop_table(ctx, ddb, table))

    done = _import_settled(ctx, ddb, started["ImportArn"])
    outcome = (done["ImportStatus"], done.get("FailureCode"))
    assert outcome == ("FAILED", "ItemValidationError"), (
        f"the import ended {outcome!r}, expected FAILED with ItemValidationError"
    )
    counts = (done.get("ErrorCount"), done.get("ImportedItemCount"), done.get("ProcessedItemCount"))
    assert counts == (len(_UNKEYED_ROWS), len(_KEYED_ROWS), len(_UNKEYED_ROWS) + len(_KEYED_ROWS)), (
        f"(ErrorCount, ImportedItemCount, ProcessedItemCount) were {counts!r}, expected "
        f"one error per unkeyed row and one import per keyed row"
    )

    described = _active_table(ctx, ddb, table)
    assert described["KeySchema"] == [{"AttributeName": "pk", "KeyType": "HASH"}], (
        f"the imported table's key schema is {described['KeySchema']!r}"
    )
    loaded = _scan_keys(ddb, table)
    assert loaded == _KEYED_ROWS, (
        f"the imported table holds {loaded!r}; only the keyed object's rows {_KEYED_ROWS!r} belong"
    )

    one = ddb.get_item(TableName=table, Key={"pk": {"S": "ivy-02"}}, ConsistentRead=True)
    assert one.get("Item", {}).get("colour") == {"S": "amber"}, (
        f"GetItem of an imported row answered {one!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
