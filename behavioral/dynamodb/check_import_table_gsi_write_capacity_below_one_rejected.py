"""import-table-gsi-write-capacity-below-one-rejected."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "import-table-gsi-write-capacity-below-one-rejected"
GROUP = "import-validation"
SERVICES = ["dynamodb"]

_PATH = "drop/orders.json"
_INDEX = "by-region"
_ORDERS = [
    {"order": {"S": "o-1"}, "zone": {"S": "north"}},
    {"order": {"S": "o-2"}, "zone": {"S": "south"}},
    {"order": {"S": "o-3"}, "zone": {"S": "north"}},
]


def _safely(undo, *absent: str):
    """A teardown calling ``undo``; it tolerates only the ``absent`` codes and raises the rest."""

    def do() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in absent:
                return
            raise

    return do


def _refused(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; success raises AssertionError."""
    try:
        reply = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned {reply!r}")


def _delete_imported(ddb, name: str) -> None:
    """Delete the table after its import stops building it, then wait for it to disappear."""
    for _ in range(300):
        # DeleteTable is refused while the table is still CREATING.
        if ddb.describe_table(TableName=name)["Table"]["TableStatus"] != "CREATING":
            break
        time.sleep(2)
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


def _delete_source(s3, name: str) -> None:
    s3.delete_object(Bucket=name, Key=_PATH)
    s3.delete_bucket(Bucket=name)


def _await_import(ddb, ctx, arn: str) -> dict:
    """The import once its status is terminal; the wait is bounded by the check's remaining time."""
    left = ctx.time_left()
    # Teardown still has to run after this wait.
    _budget_s = 900.0 if left is None else max(30.0, left - 120.0)
    limit = time.monotonic() + _budget_s
    while True:
        desc = ddb.describe_import(ImportArn=arn)["ImportTableDescription"]
        if desc["ImportStatus"] in ("COMPLETED", "FAILED", "CANCELLED"):
            return desc
        if time.monotonic() > limit:
            raise AssertionError(f"import stuck at {desc['ImportStatus']!r}")
        time.sleep(2)


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:negative-classes",
    "concern:data-plane",
    "plane:control",
    "plane:data",
    "dp:api",
)
def run(ctx) -> None:
    """ImportTable refuses a global secondary index with 0 write capacity units and creates no
    table; at 1 unit the import builds the index at 1/1 and a query on it finds the S3 rows.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_ImportTable.html
    """
    ddb = ctx.client("dynamodb")
    unvalidated = ctx.client("dynamodb", config=Config(parameter_validation=False))
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-impgsi-")
    table = ctx.unique_name("sim2real-behav-impgsi-")

    spec = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        spec["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**spec)
    ctx.on_cleanup(_safely(lambda: _delete_source(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )
    payload = "".join(f"{json.dumps({'Item': o})}\n" for o in _ORDERS)
    s3.put_object(Bucket=bucket, Key=_PATH, Body=payload.encode())

    def begin(index_write_units: int):
        return unvalidated.import_table(
            S3BucketSource={"S3Bucket": bucket, "S3KeyPrefix": _PATH},
            InputFormat="DYNAMODB_JSON",
            TableCreationParameters={
                "TableName": table,
                "AttributeDefinitions": [
                    {"AttributeName": "order", "AttributeType": "S"},
                    {"AttributeName": "zone", "AttributeType": "S"},
                ],
                "KeySchema": [{"AttributeName": "order", "KeyType": "HASH"}],
                "BillingMode": "PROVISIONED",
                "ProvisionedThroughput": {"ReadCapacityUnits": 1, "WriteCapacityUnits": 1},
                "GlobalSecondaryIndexes": [
                    {
                        "IndexName": _INDEX,
                        "KeySchema": [{"AttributeName": "zone", "KeyType": "HASH"}],
                        "Projection": {"ProjectionType": "KEYS_ONLY"},
                        "ProvisionedThroughput": {
                            "ReadCapacityUnits": 1,
                            "WriteCapacityUnits": index_write_units,
                        },
                    }
                ],
            },
        )

    code, message = _refused(lambda: begin(0))
    assert code == "ValidationException", f"an index at 0 write units was refused as {code!r}"
    expected = (
        "1 validation error detected: Value '0' at "
        "'tableCreationParameters.globalSecondaryIndexes.1.member.provisionedThroughput."
        "writeCapacityUnits' failed to satisfy constraint: Member must have value greater "
        "than or equal to 1"
    )
    assert message == expected, f"refusal message was {message!r}, expected {expected!r}"
    code, _ = _refused(lambda: ddb.describe_table(TableName=table))
    assert code == "ResourceNotFoundException", (
        f"a table exists after the refused import: DescribeTable answered {code!r}"
    )

    reply = begin(1)
    ctx.on_cleanup(_safely(lambda: _delete_imported(ddb, table), "ResourceNotFoundException"))
    final = _await_import(ddb, ctx, reply["ImportTableDescription"]["ImportArn"])
    assert final["ImportStatus"] == "COMPLETED", (
        f"the import with a 1/1 index ended {final['ImportStatus']!r}: "
        f"{final.get('FailureMessage')!r}"
    )

    indexes = ddb.describe_table(TableName=table)["Table"].get("GlobalSecondaryIndexes", [])
    sizes = {
        g["IndexName"]: (
            g["ProvisionedThroughput"]["ReadCapacityUnits"],
            g["ProvisionedThroughput"]["WriteCapacityUnits"],
        )
        for g in indexes
    }
    assert sizes == {_INDEX: (1, 1)}, f"the imported table's indexes are {sizes!r}"

    # An index read is eventually consistent, so poll until the imported rows show.
    north: list[str] = []
    for _ in range(20):
        found = ddb.query(
            TableName=table,
            IndexName=_INDEX,
            KeyConditionExpression="#z = :z",
            ExpressionAttributeNames={"#z": "zone"},
            ExpressionAttributeValues={":z": {"S": "north"}},
        )["Items"]
        north = sorted(i["order"]["S"] for i in found)
        if north == ["o-1", "o-3"]:
            break
        time.sleep(2)
    assert north == ["o-1", "o-3"], f"querying the index for zone north returned {north!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
