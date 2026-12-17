"""import-table-provisioned-without-throughput-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "import-table-provisioned-without-throughput-rejected"
GROUP = "import-validation"
SERVICES = ["dynamodb"]

_SOURCE = "csv/stock.csv"
_CSV = "part,count\nbolt,40\nnut,75\n"


def _cleanup(action, *missing: str):
    """Run ``action`` in teardown; only the listed not-found codes count as already deleted."""

    def go() -> None:
        try:
            action()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in missing:
                return
            raise

    return go


def _rejection(fn) -> tuple[str, str]:
    """What ``fn`` is refused with, as ``(code, message)``; it must not succeed."""
    try:
        value = fn()
    except ClientError as exc:
        e = exc.response["Error"]
        return e["Code"], e.get("Message", "")
    raise AssertionError(f"the request was not refused; it returned {value!r}")


def _drop(ddb, name: str) -> None:
    """Delete the table once its import has stopped building it, and wait until it is gone."""
    for _ in range(300):
        # A CREATING table cannot be deleted yet.
        if ddb.describe_table(TableName=name)["Table"]["TableStatus"] != "CREATING":
            break
        time.sleep(2)
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


def _drop_bucket(s3, name: str) -> None:
    s3.delete_object(Bucket=name, Key=_SOURCE)
    s3.delete_bucket(Bucket=name)


def _settled(ddb, ctx, arn: str) -> dict:
    """DescribeImport once the import is terminal, waiting no longer than the check can afford."""
    left = ctx.time_left()
    # Leave time for teardown.
    _budget_s = 900.0 if left is None else max(30.0, left - 120.0)
    end = time.monotonic() + _budget_s
    while True:
        d = ddb.describe_import(ImportArn=arn)["ImportTableDescription"]
        if d["ImportStatus"] in ("COMPLETED", "FAILED", "CANCELLED"):
            return d
        if time.monotonic() > end:
            raise AssertionError(f"import had not finished; status {d['ImportStatus']!r}")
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
    """ImportTable refuses a PROVISIONED table that gives no throughput and creates no table;
    adding 1 read and 1 write unit builds a 1/1 table that serves both CSV rows.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_TableCreationParameters.html
    """
    ddb = ctx.client("dynamodb")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-impnopt-")
    table = ctx.unique_name("sim2real-behav-impnopt-")

    made = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        made["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**made)
    ctx.on_cleanup(_cleanup(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )
    s3.put_object(Bucket=bucket, Key=_SOURCE, Body=_CSV.encode())

    base = {
        "TableName": table,
        "AttributeDefinitions": [{"AttributeName": "part", "AttributeType": "S"}],
        "KeySchema": [{"AttributeName": "part", "KeyType": "HASH"}],
        "BillingMode": "PROVISIONED",
    }

    def kick(creation: dict):
        return ddb.import_table(
            S3BucketSource={"S3Bucket": bucket, "S3KeyPrefix": "csv/"},
            InputFormat="CSV",
            TableCreationParameters=creation,
        )

    code, message = _rejection(lambda: kick(base))
    assert code == "ValidationException", f"PROVISIONED with no throughput gave {code!r}"
    text = (
        "One or more parameter values were invalid: ReadCapacityUnits and WriteCapacityUnits "
        "must both be specified when BillingMode is PROVISIONED"
    )
    assert message == text, f"refusal message was {message!r}, expected {text!r}"
    code, _ = _rejection(lambda: ddb.describe_table(TableName=table))
    assert code == "ResourceNotFoundException", (
        f"DescribeTable after the refused import answered {code!r}, not ResourceNotFoundException"
    )

    sized = dict(base, ProvisionedThroughput={"ReadCapacityUnits": 1, "WriteCapacityUnits": 1})
    begun = kick(sized)
    ctx.on_cleanup(_cleanup(lambda: _drop(ddb, table), "ResourceNotFoundException"))
    result = _settled(ddb, ctx, begun["ImportTableDescription"]["ImportArn"])
    assert result["ImportStatus"] == "COMPLETED", (
        f"the sized import ended {result['ImportStatus']!r}: {result.get('FailureMessage')!r}"
    )

    assert result.get("ImportedItemCount") == 2, (
        f"the sized import reported {result.get('ImportedItemCount')!r} items, expected 2"
    )

    shape = ddb.describe_table(TableName=table)["Table"]["ProvisionedThroughput"]
    pair = (shape["ReadCapacityUnits"], shape["WriteCapacityUnits"])
    assert pair == (1, 1), f"the imported table carries read/write units {pair!r}, not (1, 1)"

    # CSV values import as strings.
    for part, count in (("bolt", "40"), ("nut", "75")):
        got = ddb.get_item(TableName=table, Key={"part": {"S": part}}, ConsistentRead=True)
        want = {"part": {"S": part}, "count": {"S": count}}
        assert got.get("Item") == want, (
            f"the CSV row for {part} read back as {got.get('Item')!r}, expected {want!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
