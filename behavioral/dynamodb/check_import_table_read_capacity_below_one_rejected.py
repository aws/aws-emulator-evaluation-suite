"""import-table-read-capacity-below-one-rejected."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "import-table-read-capacity-below-one-rejected"
GROUP = "import-validation"
SERVICES = ["dynamodb"]

_KEY = "load/orders.json"
_ORDERS = [
    {"order": {"S": "o-17"}, "region": {"S": "north"}, "total": {"N": "12"}},
    {"order": {"S": "o-23"}, "region": {"S": "south"}, "total": {"N": "30"}},
]
_SAYS = (
    "1 validation error detected: Value '0' at '{path}.readCapacityUnits' failed to satisfy "
    "constraint: Member must have value greater than or equal to 1"
)


def _undo(step, *gone: str):
    """Teardown that runs ``step``; it tolerates only the given not-found error codes."""

    def call() -> None:
        try:
            step()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _refusal(fn) -> tuple[str, str]:
    """Code and message of the error ``fn`` raises; it raises itself if ``fn`` succeeds."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the request was accepted instead of refused: {answer!r}")


def _remove_table(ddb, name: str) -> None:
    """Delete the table when it is no longer CREATING and wait for it to disappear."""
    for _ in range(300):
        # DeleteTable refuses a table the import is still building.
        if ddb.describe_table(TableName=name)["Table"]["TableStatus"] != "CREATING":
            break
        time.sleep(2)
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


def _remove_bucket(s3, name: str) -> None:
    s3.delete_object(Bucket=name, Key=_KEY)
    s3.delete_bucket(Bucket=name)


def _finished(ddb, ctx, arn: str) -> dict:
    """The import's description at a terminal status, polled within the check's remaining time."""
    left = ctx.time_left()
    # Keep two minutes for deleting the table and bucket.
    _budget_s = 900.0 if left is None else max(30.0, left - 120.0)
    stop = time.monotonic() + _budget_s
    while True:
        info = ddb.describe_import(ImportArn=arn)["ImportTableDescription"]
        if info["ImportStatus"] in ("COMPLETED", "FAILED", "CANCELLED"):
            return info
        if time.monotonic() > stop:
            raise AssertionError(f"the import was still {info['ImportStatus']!r} when time ran out")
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
    """ImportTable refuses 0 read capacity units on the new table and, separately, on its GSI,
    building nothing; with 1 unit on both the import completes, the table and index read 1/1,
    and the S3 rows are served by key and through the index.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_ProvisionedThroughput.html
    """
    ddb = ctx.client("dynamodb")
    raw = ctx.client("dynamodb", config=Config(parameter_validation=False))
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-imprcu-")
    table = ctx.unique_name("sim2real-behav-imprcu-")

    spec = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        spec["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**spec)
    ctx.on_cleanup(_undo(lambda: _remove_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )
    lines = "".join(json.dumps({"Item": order}) + "\n" for order in _ORDERS)
    s3.put_object(Bucket=bucket, Key=_KEY, Body=lines.encode())

    def start(table_reads: int, index_reads: int):
        return raw.import_table(
            S3BucketSource={"S3Bucket": bucket, "S3KeyPrefix": _KEY},
            InputFormat="DYNAMODB_JSON",
            InputCompressionType="NONE",
            TableCreationParameters={
                "TableName": table,
                "AttributeDefinitions": [
                    {"AttributeName": "order", "AttributeType": "S"},
                    {"AttributeName": "region", "AttributeType": "S"},
                ],
                "KeySchema": [{"AttributeName": "order", "KeyType": "HASH"}],
                "BillingMode": "PROVISIONED",
                "ProvisionedThroughput": {
                    "ReadCapacityUnits": table_reads,
                    "WriteCapacityUnits": 1,
                },
                "GlobalSecondaryIndexes": [
                    {
                        "IndexName": "by-region",
                        "KeySchema": [{"AttributeName": "region", "KeyType": "HASH"}],
                        "Projection": {"ProjectionType": "ALL"},
                        "ProvisionedThroughput": {
                            "ReadCapacityUnits": index_reads,
                            "WriteCapacityUnits": 1,
                        },
                    }
                ],
            },
        )

    refusals = (
        ((0, 1), "tableCreationParameters.provisionedThroughput"),
        ((1, 0), "tableCreationParameters.globalSecondaryIndexes.1.member.provisionedThroughput"),
    )
    for (table_reads, index_reads), path in refusals:
        code, message = _refusal(lambda: start(table_reads, index_reads))
        assert code == "ValidationException", (
            f"0 read units at {path} was refused with {code!r}, not ValidationException"
        )
        want = _SAYS.format(path=path)
        assert message == want, f"refusal message was {message!r}, expected {want!r}"
        code, _ = _refusal(lambda: ddb.describe_table(TableName=table))
        assert code == "ResourceNotFoundException", (
            f"after 0 read units at {path} was refused, DescribeTable answered {code!r}"
        )

    begun = start(1, 1)
    ctx.on_cleanup(_undo(lambda: _remove_table(ddb, table), "ResourceNotFoundException"))
    final = _finished(ddb, ctx, begun["ImportTableDescription"]["ImportArn"])
    assert final["ImportStatus"] == "COMPLETED", (
        f"the import at 1 read unit ended {final['ImportStatus']!r}: "
        f"{final.get('FailureCode')!r} {final.get('FailureMessage')!r}"
    )
    assert final.get("ImportedItemCount") == len(_ORDERS), (
        f"ImportedItemCount was {final.get('ImportedItemCount')!r}, expected {len(_ORDERS)}"
    )

    built = ddb.describe_table(TableName=table)["Table"]
    seen = {"table": built["ProvisionedThroughput"]}
    for index in built["GlobalSecondaryIndexes"]:
        seen[index["IndexName"]] = index["ProvisionedThroughput"]
    units = {k: (v["ReadCapacityUnits"], v["WriteCapacityUnits"]) for k, v in seen.items()}
    assert units == {"table": (1, 1), "by-region": (1, 1)}, f"read/write units were {units!r}"

    for order in _ORDERS:
        got = ddb.get_item(TableName=table, Key={"order": order["order"]}, ConsistentRead=True)
        assert got.get("Item") == order, (
            f"order {order['order']['S']} read back as {got.get('Item')!r}"
        )

    # A GSI is eventually consistent, so the index read is polled until it converges.
    stop = time.monotonic() + 60.0
    while True:
        hits = ddb.query(
            TableName=table,
            IndexName="by-region",
            KeyConditionExpression="#r = :r",
            ExpressionAttributeNames={"#r": "region"},
            ExpressionAttributeValues={":r": {"S": "south"}},
        )["Items"]
        if hits == [_ORDERS[1]] or time.monotonic() > stop:
            break
        time.sleep(2)
    assert hits == [_ORDERS[1]], f"the by-region index returned {hits!r} for south"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
