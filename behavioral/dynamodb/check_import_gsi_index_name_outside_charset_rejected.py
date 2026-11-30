"""import-gsi-index-name-outside-charset-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "import-gsi-index-name-outside-charset-rejected"
GROUP = "import-validation"
SERVICES = ["dynamodb"]

_ROWS = "pk,colour\nrow-1,teal\nrow-2,amber\nrow-3,teal\n"
_LEGAL_INDEX = "by.colour-v1_x"
_ILLEGAL_INDEX = "by:colour"
_TERMINAL = ("COMPLETED", "FAILED", "CANCELLED")


def _error(fn) -> tuple:
    """(code, message) of the refusal ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _creation(table: str, index: str) -> dict:
    return {
        "TableName": table,
        "AttributeDefinitions": [
            {"AttributeName": "pk", "AttributeType": "S"},
            {"AttributeName": "colour", "AttributeType": "S"},
        ],
        "KeySchema": [{"AttributeName": "pk", "KeyType": "HASH"}],
        "BillingMode": "PAY_PER_REQUEST",
        "GlobalSecondaryIndexes": [
            {
                "IndexName": index,
                "KeySchema": [{"AttributeName": "colour", "KeyType": "HASH"}],
                "Projection": {"ProjectionType": "ALL"},
            }
        ],
    }


def _await_import(ddb, arn: str, budget_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        desc = ddb.describe_import(ImportArn=arn)["ImportTableDescription"]
        if desc["ImportStatus"] in _TERMINAL:
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"import still {desc['ImportStatus']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _drop_imported_table(ddb, arn: str, table: str, budget_s: float) -> None:
    """Wait for the import to end, then delete the table it made and wait until it is gone."""
    _await_import(ddb, arn, budget_s)
    try:
        ddb.delete_table(TableName=table)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    attempts = max(1, int(budget_s // 2))
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": attempts}
    )


def _index_rows(ddb, table: str, colour: str, budget_s: float) -> list:
    """Poll the index until it serves the two rows of ``colour``."""
    deadline = time.monotonic() + budget_s
    while True:
        items = ddb.query(
            TableName=table,
            IndexName=_LEGAL_INDEX,
            KeyConditionExpression="colour = :c",
            ExpressionAttributeValues={":c": {"S": colour}},
        )["Items"]
        if len(items) >= 2 or time.monotonic() > deadline:
            return items
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """An import whose index name holds a character outside [a-zA-Z0-9_.-] is refused and creates
    no table, while the same import with a legal dotted, dashed name serves rows through that index.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_ImportTable.html
    """
    ddb = ctx.client("dynamodb")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-ddbimpix-").lower()
    refused_table = ctx.unique_name("sim2real-behav-impix-refused-")
    served_table = ctx.unique_name("sim2real-behav-impix-served-")
    key = "rows/part-0001.csv"

    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )
    s3.put_object(Bucket=bucket, Key=key, Body=_ROWS.encode())
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key=key), "NoSuchBucket"))
    source = {"S3Bucket": bucket, "S3KeyPrefix": "rows/"}

    # Only an import that was wrongly accepted leaves this table behind.
    ctx.on_cleanup(
        _teardown(lambda: ddb.delete_table(TableName=refused_table), "ResourceNotFoundException")
    )
    got = _error(
        lambda: ddb.import_table(
            S3BucketSource=source,
            InputFormat="CSV",
            TableCreationParameters=_creation(refused_table, _ILLEGAL_INDEX),
        )
    )
    assert got == (
        "ValidationException",
        f"1 validation error detected: Value '{_ILLEGAL_INDEX}' at "
        "'tableCreationParameters.globalSecondaryIndexes.1.member.indexName' failed to satisfy "
        "constraint: Member must satisfy regular expression pattern: [a-zA-Z0-9_.-]+",
    ), f"an import naming index {_ILLEGAL_INDEX!r} answered {got!r}"

    absent_code, absent_msg = _error(lambda: ddb.describe_table(TableName=refused_table))
    assert absent_code == "ResourceNotFoundException", (
        f"the refused import's table answered code {absent_code!r}"
    )
    assert absent_msg.startswith("Requested resource not found: Table: ") and absent_msg.endswith(
        " not found"
    ), f"the refused import's table answered message {absent_msg!r}"

    started = ddb.import_table(
        S3BucketSource=source,
        InputFormat="CSV",
        TableCreationParameters=_creation(served_table, _LEGAL_INDEX),
    )["ImportTableDescription"]
    arn = started["ImportArn"]
    ctx.on_cleanup(
        lambda: _drop_imported_table(ddb, arn, served_table, max(30.0, (ctx.time_left() or 600.0) - 15.0))
    )

    done = _await_import(ddb, arn, max(60.0, (ctx.time_left() or 900.0) - 120.0))
    assert done["ImportStatus"] == "COMPLETED", (
        f"the import with index {_LEGAL_INDEX!r} ended {done['ImportStatus']!r}: "
        f"{done.get('FailureCode')!r}"
    )
    assert done.get("ImportedItemCount") == 3, (
        f"the import reported {done.get('ImportedItemCount')!r} imported items, expected 3"
    )

    indexes = ddb.describe_table(TableName=served_table)["Table"].get("GlobalSecondaryIndexes", [])
    names = [ix["IndexName"] for ix in indexes]
    assert names == [_LEGAL_INDEX], f"the imported table lists indexes {names!r}"

    items = _index_rows(ddb, served_table, "teal", max(30.0, min(120.0, (ctx.time_left() or 300.0) - 60.0)))
    pks = sorted(it["pk"]["S"] for it in items)
    assert pks == ["row-1", "row-3"], f"index {_LEGAL_INDEX!r} served pk values {pks!r} for teal"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
